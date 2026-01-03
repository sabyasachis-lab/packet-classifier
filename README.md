# PacketClassifier - Radix Trie Based Packet Filtering

## Overview
A high-performance packet classifier using nested Radix Tries for efficient 5-tuple rule matching.

## Features
- IPv4 longest prefix matching
- Port range expansion in radix tries
- 5-tuple rule evaluation (src_ip, dest_ip, src_port, dest_port, protocol)
- Configurable rule matching policies (first-match vs best-match)
- Array-based storage for cache efficiency
- Support for 1000+ rules

## Architecture
```
Packet: (src_ip, dest_ip, src_port, dest_port, protocol)
Lookup: src_ip_trie -> dest_ip_trie -> src_port_trie -> dest_port_trie -> protocol_trie
```

## Build
```bash
make          # Build the classifier
make test     # Run tests
make clean    # Clean build artifacts
```

## Usage
```c
#include "packet_classifier.h"

// Initialize classifier
packet_classifier_t classifier;
pc_init(&classifier, RULE_MATCH_FIRST);

// Add rule: ANY, 10.1.1.1, ANY, 80, TCP -> DROP
rule_t rule = {
    .src_ip = 0, .src_prefix_len = 0,      // ANY
    .dest_ip = inet_addr("10.1.1.1"), .dest_prefix_len = 32,
    .src_port_start = 0, .src_port_end = 65535,  // ANY
    .dest_port_start = 80, .dest_port_end = 80,
    .protocol = 6,  // TCP
    .action = RULE_DROP
};
pc_add_rule(&classifier, &rule);

// Lookup packet
packet_t packet = {
    .src_ip = inet_addr("192.168.1.100"),
    .dest_ip = inet_addr("10.1.1.1"),
    .src_port = 12345,
    .dest_port = 80,
    .protocol = 6
};

rule_t* matched_rule = pc_lookup(&classifier, &packet);
if (matched_rule && matched_rule->action == RULE_DROP) {
    // Drop packet
}
```