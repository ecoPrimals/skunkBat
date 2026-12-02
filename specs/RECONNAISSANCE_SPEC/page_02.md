# RECONNAISSANCE SPEC — page 2 of 2

## 9. Testing Strategy

### 9.1 Unit Tests

```rust
#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_topology_discovery() {
        let scanner = create_test_scanner();
        let topology = scanner.discover_topology().await.unwrap();
        
        assert!(!topology.nodes.is_empty());
        assert!(topology.expires_at > Timestamp::now());
    }
    
    #[tokio::test]
    async fn test_scope_enforcement() {
        let enforcer = create_test_enforcer();
        let out_of_scope = Target::new("192.168.99.1");
        
        let result = enforcer.enforce_scan(out_of_scope).await;
        assert!(matches!(result, Err(ReconError::OutOfScope(_))));
    }
    
    #[tokio::test]
    async fn test_ephemeral_storage() {
        let storage = create_test_storage();
        let topology = create_test_topology();
        
        let id = storage.store(topology, Duration::hours(1)).await.unwrap();
        
        // Fast-forward time
        tokio::time::advance(Duration::hours(2)).await;
        
        // Should be auto-deleted
        let result = storage.retrieve(id).await;
        assert!(matches!(result, Err(StorageError::Expired)));
    }
}
```

### 9.2 Integration Tests

**Test Scenarios:**
1. BearDog lineage verification integration
2. Songbird topology discovery integration
3. BiomeOS health reporting integration
4. End-to-end reconnaissance flow

### 9.3 Security Tests

**Test Scenarios:**
1. Out-of-scope scan prevention
2. Consent verification enforcement
3. Rate limiting effectiveness
4. Data encryption validation
5. Secure deletion verification

---

## 10. Roadmap

### Phase 1: Foundation (Weeks 1-2)
- [ ] Basic network scanner (active + passive)
- [ ] Asset discovery and inventory
- [ ] Topology graph construction
- [ ] Local storage with TTL

### Phase 2: Integration (Weeks 3-4)
- [ ] BearDog lineage integration
- [ ] Songbird topology integration
- [ ] BiomeOS health reporting
- [ ] Scope enforcement and consent

### Phase 3: Advanced Features (Weeks 5-6)
- [ ] Pattern analysis (baseline profiling)
- [ ] Anomaly detection
- [ ] Performance optimization (caching)
- [ ] Export in multiple formats

### Phase 4: Hardening (Weeks 7-8)
- [ ] Security audit and penetration testing
- [ ] Comprehensive test suite (90% coverage)
- [ ] Documentation and examples
- [ ] Production deployment readiness

---

## 11. Related Specifications

- **THREAT_DETECTION_SPEC.md:** How reconnaissance feeds threat detection
- **AUTO_DEFENSE_SPEC.md:** How reconnaissance enables defensive responses
- **OBSERVABILITY_SPEC.md:** How reconnaissance data is made observable
- **RECONNAISSANCE_NOT_SURVEILLANCE.md:** Ethical framework and principles

---

## Appendix A: Glossary

**Asset:** A device or system on YOUR network (server, workstation, IoT device, etc.)

**Lineage:** Genetic ancestry chain via BearDog (determines family vs. stranger)

**Reconnaissance:** Watching YOUR systems FOR YOU (defensive intelligence)

**Scope:** The networks and systems you explicitly own and scan

**Surveillance:** Watching others without consent (what we DON'T do)

**Topology:** The structure and connections of YOUR network

**TTL:** Time-to-live (how long data is kept before auto-deletion)

---

## Appendix B: Configuration Example

```yaml
# skunkbat-reconnaissance.yaml
reconnaissance:
  # Enable reconnaissance
  enabled: true
  
  # Networks to scan (YOUR networks only)
  scope:
    owned_networks:
      - "192.168.1.0/24"    # Home network
      - "10.0.0.0/16"       # Lab network
    excluded:
      - "192.168.1.100"     # Privacy zone (don't scan)
  
  # Scanning configuration
  scanning:
    # Scan techniques
    techniques:
      - active_port_scan
      - passive_listening
      - songbird_integration
    
    # Rate limiting (politeness)
    rate_limit:
      max_packets_per_second: 100
      backoff_on_congestion: true
    
    # Scan schedule (off-peak hours)
    schedule:
      enabled: true
      cron: "0 2 * * *"  # 2 AM daily
  
  # Data management
  data:
    # Local storage
    storage:
      backend: local
      path: /var/lib/skunkbat/recon
      encryption: true
    
    # Ephemeral by design
    retention:
      default_ttl: 24h
      max_ttl: 7d
      auto_prune: true
    
    # Export formats
    export:
      formats: [json, yaml, csv]
  
  # Integration
  integration:
    # BearDog lineage verification
    beardog:
      enabled: true
      discovery: auto  # 4-tier discovery
    
    # Songbird topology discovery
    songbird:
      enabled: true
      discovery: auto
    
    # BiomeOS health reporting
    biomeos:
      enabled: true
      report_interval: 60s
  
  # Security
  security:
    # Consent verification
    consent:
      required: true
      verification_method: explicit
    
    # Audit logging
    audit:
      enabled: true
      log_path: /var/log/skunkbat/recon-audit.log
      signing: true  # Cryptographically signed logs
```

---

**End of Reconnaissance Specification**

**Next:** See THREAT_DETECTION_SPEC.md for how reconnaissance data feeds threat analysis.

