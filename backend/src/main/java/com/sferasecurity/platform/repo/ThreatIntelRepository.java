package com.sferasecurity.platform.repo;

import com.sferasecurity.platform.domain.ThreatIntel;
import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ThreatIntelRepository extends JpaRepository<ThreatIntel, String> {
    List<ThreatIntel> findByCveIn(Collection<String> cves);
}
