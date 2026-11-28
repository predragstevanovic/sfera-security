package com.sferasecurity.platform.scan;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Runs an external command with a hard timeout; output is captured to a temp file, never a shell. */
public final class ProcessRunner {

    public record Result(int exitCode, String output) {
        public String tail() {
            String o = output == null ? "" : output.strip();
            return o.length() > 600 ? "…" + o.substring(o.length() - 600) : o;
        }
    }

    private ProcessRunner() {
    }

    public static Result run(List<String> command, Path workDir, Duration timeout, Map<String, String> env)
            throws IOException {
        Path log = Files.createTempFile("sfera-proc", ".log");
        try {
            ProcessBuilder pb = new ProcessBuilder(command)
                    .directory(workDir.toFile())
                    .redirectErrorStream(true)
                    .redirectOutput(log.toFile());
            pb.environment().putAll(env);
            Process p = pb.start();
            boolean done;
            try {
                done = p.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                p.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted while running " + command.getFirst());
            }
            if (!done) {
                p.destroyForcibly();
                throw new IOException(command.getFirst() + " timed out after " + timeout.toMinutes() + " min");
            }
            String out = Files.size(log) > 64_000 ? tailOf(log) : Files.readString(log);
            return new Result(p.exitValue(), out);
        } finally {
            Files.deleteIfExists(log);
        }
    }

    /** Like {@link #run}, but stdout goes to {@code stdoutFile} (for tools that only print reports). */
    public static Result runToFile(List<String> command, Path workDir, Duration timeout, Map<String, String> env,
                                   Path stdoutFile) throws IOException {
        Path err = Files.createTempFile("sfera-proc", ".err");
        try {
            ProcessBuilder pb = new ProcessBuilder(command)
                    .directory(workDir.toFile())
                    .redirectOutput(stdoutFile.toFile())
                    .redirectError(err.toFile());
            pb.environment().putAll(env);
            Process p = pb.start();
            try {
                if (!p.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                    p.destroyForcibly();
                    throw new IOException(command.getFirst() + " timed out after " + timeout.toMinutes() + " min");
                }
            } catch (InterruptedException e) {
                p.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted while running " + command.getFirst());
            }
            String errText = Files.size(err) > 64_000 ? tailOf(err) : Files.readString(err);
            return new Result(p.exitValue(), errText);
        } finally {
            Files.deleteIfExists(err);
        }
    }

    public static boolean available(String binary) {
        try {
            Process p = new ProcessBuilder(binary, "--version").redirectErrorStream(true).start();
            p.getInputStream().readAllBytes();
            return p.waitFor(20, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static String tailOf(Path log) throws IOException {
        byte[] all = Files.readAllBytes(log);
        return new String(all, all.length - 64_000, 64_000, java.nio.charset.StandardCharsets.UTF_8);
    }
}
