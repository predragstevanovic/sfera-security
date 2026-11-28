package com.sferasecurity.platform;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class SferaApplication {

    public static void main(String[] args) {
        SpringApplication.run(SferaApplication.class, args);
    }
}
