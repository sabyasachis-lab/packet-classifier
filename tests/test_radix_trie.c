#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "../src/radix_trie.h"

/* Test data structure */
typedef struct {
    uint32_t rule_id;
    char action[32];
} test_rule_t;

/* Test helper functions */
static void print_test_header(const char *test_name);
static void print_test_result(const char *test_name, bool passed);
static bool test_basic_operations(void);
static bool test_lpm_functionality(void);
static bool test_edge_cases(void);
static bool test_performance(void);

int main(void) {
    printf("=== Radix Trie Test Suite ===\n\n");
    
    bool all_tests_passed = true;
    
    /* Run test suites */
    all_tests_passed &= test_basic_operations();
    all_tests_passed &= test_lpm_functionality();
    all_tests_passed &= test_edge_cases();
    all_tests_passed &= test_performance();
    
    printf("\n=== Test Summary ===\n");
    if (all_tests_passed) {
        printf("✅ All tests PASSED!\n");
        return 0;
    } else {
        printf("❌ Some tests FAILED!\n");
        return 1;
    }
}

static void print_test_header(const char *test_name) {
    printf("--- %s ---\n", test_name);
}

static void print_test_result(const char *test_name, bool passed) {
    printf("%s %s\n", passed ? "✅" : "❌", test_name);
}

static bool test_basic_operations(void) {
    print_test_header("Basic Operations Test");
    
    radix_trie_t trie;
    radix_trie_result_t result;
    radix_trie_lookup_result_t lookup_result;
    
    /* Test 1: Initialize trie */
    result = radix_trie_init(&trie);
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Trie initialization", false);
        return false;
    }
    print_test_result("Trie initialization", true);
    
    /* Test 2: Insert a simple prefix */
    test_rule_t rule1 = {1, "ALLOW"};
    uint32_t prefix1;
    radix_trie_str_to_ipv4("192.168.1.0", &prefix1);
    
    result = radix_trie_insert(&trie, prefix1, 24, &rule1, sizeof(rule1));
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Insert prefix 192.168.1.0/24", false);
        return false;
    }
    print_test_result("Insert prefix 192.168.1.0/24", true);
    
    /* Test 3: Lookup exact match */
    result = radix_trie_lookup_exact(&trie, prefix1, 24, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("Exact lookup for 192.168.1.0/24", false);
        return false;
    }
    
    test_rule_t *found_rule = (test_rule_t*)lookup_result.data;
    if (found_rule->rule_id != 1 || strcmp(found_rule->action, "ALLOW") != 0) {
        print_test_result("Exact lookup data verification", false);
        return false;
    }
    print_test_result("Exact lookup for 192.168.1.0/24", true);
    
    /* Test 4: Insert more prefixes */
    test_rule_t rule2 = {2, "DENY"};
    uint32_t prefix2;
    radix_trie_str_to_ipv4("10.0.0.0", &prefix2);
    
    result = radix_trie_insert(&trie, prefix2, 8, &rule2, sizeof(rule2));
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Insert prefix 10.0.0.0/8", false);
        return false;
    }
    print_test_result("Insert prefix 10.0.0.0/8", true);
    
    /* Test 5: Insert overlapping prefix */
    test_rule_t rule3 = {3, "LOG"};
    uint32_t prefix3;
    radix_trie_str_to_ipv4("192.168.0.0", &prefix3);
    
    result = radix_trie_insert(&trie, prefix3, 16, &rule3, sizeof(rule3));
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Insert overlapping prefix 192.168.0.0/16", false);
        return false;
    }
    print_test_result("Insert overlapping prefix 192.168.0.0/16", true);
    
    /* Test 6: Verify all prefixes exist */
    result = radix_trie_lookup_exact(&trie, prefix1, 24, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("Verify 192.168.1.0/24 still exists", false);
        return false;
    }
    print_test_result("Verify 192.168.1.0/24 still exists", true);
    
    result = radix_trie_lookup_exact(&trie, prefix2, 8, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("Verify 10.0.0.0/8 exists", false);
        return false;
    }
    print_test_result("Verify 10.0.0.0/8 exists", true);
    
    result = radix_trie_lookup_exact(&trie, prefix3, 16, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("Verify 192.168.0.0/16 exists", false);
        return false;
    }
    print_test_result("Verify 192.168.0.0/16 exists", true);
    
    /* Test 7: Check statistics */
    uint16_t total_nodes;
    uint32_t total_prefixes;
    uint32_t max_depth;
    
    result = radix_trie_get_stats(&trie, &total_nodes, &total_prefixes, &max_depth);
    if (result != RADIX_TRIE_SUCCESS || total_prefixes != 3) {
        print_test_result("Statistics check", false);
        return false;
    }
    print_test_result("Statistics check", true);
    
    printf("  Total nodes: %u, Total prefixes: %u, Max depth: %u\n", 
           total_nodes, total_prefixes, max_depth);
    
    /* Cleanup */
    radix_trie_cleanup(&trie);
    print_test_result("Cleanup", true);
    
    printf("\n");
    return true;
}

static bool test_lpm_functionality(void) {
    print_test_header("Longest Prefix Match Test");
    
    radix_trie_t trie;
    radix_trie_result_t result;
    radix_trie_lookup_result_t lookup_result;
    
    /* Initialize trie */
    result = radix_trie_init(&trie);
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Trie initialization", false);
        return false;
    }
    
    /* Insert overlapping prefixes with different specificity */
    test_rule_t rule_default = {0, "DEFAULT"};
    test_rule_t rule_10 = {1, "CORPORATE"};
    test_rule_t rule_10_1 = {2, "SUBNET_A"};
    test_rule_t rule_10_1_1 = {3, "HOST_SPECIFIC"};
    
    uint32_t prefix_default, prefix_10, prefix_10_1, prefix_10_1_1;
    radix_trie_str_to_ipv4("0.0.0.0", &prefix_default);
    radix_trie_str_to_ipv4("10.0.0.0", &prefix_10);
    radix_trie_str_to_ipv4("10.1.0.0", &prefix_10_1);
    radix_trie_str_to_ipv4("10.1.1.0", &prefix_10_1_1);
    
    /* Insert prefixes */
    radix_trie_insert(&trie, prefix_default, 0, &rule_default, sizeof(rule_default));
    radix_trie_insert(&trie, prefix_10, 8, &rule_10, sizeof(rule_10));
    radix_trie_insert(&trie, prefix_10_1, 16, &rule_10_1, sizeof(rule_10_1));
    radix_trie_insert(&trie, prefix_10_1_1, 24, &rule_10_1_1, sizeof(rule_10_1_1));
    
    /* Test LPM for different addresses */
    
    /* Test 1: Address matching most specific prefix */
    uint32_t test_addr1;
    radix_trie_str_to_ipv4("10.1.1.100", &test_addr1);
    
    result = radix_trie_lookup_lpm(&trie, test_addr1, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("LPM for 10.1.1.100", false);
        return false;
    }
    
    test_rule_t *found_rule = (test_rule_t*)lookup_result.data;
    if (found_rule->rule_id != 3 || lookup_result.matched_prefix_len != 24) {
        print_test_result("LPM for 10.1.1.100 - correct match", false);
        return false;
    }
    print_test_result("LPM for 10.1.1.100 -> 10.1.1.0/24", true);
    
    /* Test 2: Address matching intermediate prefix */
    uint32_t test_addr2;
    radix_trie_str_to_ipv4("10.1.2.100", &test_addr2);
    
    result = radix_trie_lookup_lpm(&trie, test_addr2, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("LPM for 10.1.2.100", false);
        return false;
    }
    
    found_rule = (test_rule_t*)lookup_result.data;
    if (found_rule->rule_id != 2 || lookup_result.matched_prefix_len != 16) {
        print_test_result("LPM for 10.1.2.100 - correct match", false);
        return false;
    }
    print_test_result("LPM for 10.1.2.100 -> 10.1.0.0/16", true);
    
    /* Test 3: Address matching broad prefix */
    uint32_t test_addr3;
    radix_trie_str_to_ipv4("10.5.0.1", &test_addr3);
    
    result = radix_trie_lookup_lpm(&trie, test_addr3, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("LPM for 10.5.0.1", false);
        return false;
    }
    
    found_rule = (test_rule_t*)lookup_result.data;
    if (found_rule->rule_id != 1 || lookup_result.matched_prefix_len != 8) {
        print_test_result("LPM for 10.5.0.1 - correct match", false);
        return false;
    }
    print_test_result("LPM for 10.5.0.1 -> 10.0.0.0/8", true);
    
    /* Test 4: Address matching default route */
    uint32_t test_addr4;
    radix_trie_str_to_ipv4("8.8.8.8", &test_addr4);
    
    result = radix_trie_lookup_lpm(&trie, test_addr4, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("LPM for 8.8.8.8", false);
        return false;
    }
    
    found_rule = (test_rule_t*)lookup_result.data;
    if (found_rule->rule_id != 0 || lookup_result.matched_prefix_len != 0) {
        print_test_result("LPM for 8.8.8.8 - correct match", false);
        return false;
    }
    print_test_result("LPM for 8.8.8.8 -> 0.0.0.0/0 (default)", true);
    
    /* Cleanup */
    radix_trie_cleanup(&trie);
    
    printf("\n");
    return true;
}

static bool test_edge_cases(void) {
    print_test_header("Edge Cases Test");
    
    radix_trie_t trie;
    radix_trie_result_t result;
    radix_trie_lookup_result_t lookup_result;
    
    /* Initialize trie */
    result = radix_trie_init(&trie);
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Trie initialization", false);
        return false;
    }
    
    /* Test 1: Insert /32 prefix (host route) */
    test_rule_t rule_host = {100, "HOST"};
    uint32_t host_addr;
    radix_trie_str_to_ipv4("192.168.1.1", &host_addr);
    
    result = radix_trie_insert(&trie, host_addr, 32, &rule_host, sizeof(rule_host));
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Insert /32 host route", false);
        return false;
    }
    print_test_result("Insert /32 host route", true);
    
    /* Test 2: Lookup exact host */
    result = radix_trie_lookup_exact(&trie, host_addr, 32, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found) {
        print_test_result("Exact lookup for /32 route", false);
        return false;
    }
    print_test_result("Exact lookup for /32 route", true);
    
    /* Test 3: LPM for exact host should match */
    result = radix_trie_lookup_lpm(&trie, host_addr, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found || 
        lookup_result.matched_prefix_len != 32) {
        print_test_result("LPM for exact host address", false);
        return false;
    }
    print_test_result("LPM for exact host address", true);
    
    /* Test 4: Insert /0 default route */
    test_rule_t rule_default = {0, "DEFAULT"};
    result = radix_trie_insert(&trie, 0, 0, &rule_default, sizeof(rule_default));
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Insert /0 default route", false);
        return false;
    }
    print_test_result("Insert /0 default route", true);
    
    /* Test 5: Lookup non-existent prefix should fail for exact */
    uint32_t nonexistent_prefix;
    radix_trie_str_to_ipv4("172.16.0.0", &nonexistent_prefix);
    
    result = radix_trie_lookup_exact(&trie, nonexistent_prefix, 12, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || lookup_result.found) {
        print_test_result("Exact lookup for non-existent prefix", false);
        return false;
    }
    print_test_result("Exact lookup for non-existent prefix", true);
    
    /* Test 6: LPM for non-existent should match default */
    result = radix_trie_lookup_lpm(&trie, nonexistent_prefix, &lookup_result);
    if (result != RADIX_TRIE_SUCCESS || !lookup_result.found ||
        lookup_result.matched_prefix_len != 0) {
        print_test_result("LPM for non-existent falls back to default", false);
        return false;
    }
    print_test_result("LPM for non-existent falls back to default", true);
    
    /* Test 7: Invalid prefix length */
    result = radix_trie_insert(&trie, 0, 33, &rule_default, sizeof(rule_default));
    if (result == RADIX_TRIE_SUCCESS) {
        print_test_result("Reject invalid prefix length", false);
        return false;
    }
    print_test_result("Reject invalid prefix length", true);
    
    /* Test 8: NULL pointer checks */
    result = radix_trie_insert(NULL, 0, 0, &rule_default, sizeof(rule_default));
    if (result == RADIX_TRIE_SUCCESS) {
        print_test_result("Reject NULL trie pointer", false);
        return false;
    }
    print_test_result("Reject NULL trie pointer", true);
    
    /* Cleanup */
    radix_trie_cleanup(&trie);
    
    printf("\n");
    return true;
}

static bool test_performance(void) {
    print_test_header("Performance Test");
    
    radix_trie_t trie;
    radix_trie_result_t result;
    
    /* Initialize trie */
    result = radix_trie_init(&trie);
    if (result != RADIX_TRIE_SUCCESS) {
        print_test_result("Trie initialization", false);
        return false;
    }
    
    /* Test 1: Insert many prefixes */
    const int num_prefixes = 1000;
    test_rule_t rules[num_prefixes];
    
    printf("Inserting %d prefixes...\n", num_prefixes);
    for (int i = 0; i < num_prefixes; i++) {
        rules[i].rule_id = i;
        snprintf(rules[i].action, sizeof(rules[i].action), "RULE_%d", i);
        
        /* Generate varied prefixes */
        uint32_t prefix = ((uint32_t)i << 16) | (i & 0xFF);
        uint8_t prefix_len = 16 + (i % 16); /* /16 to /31 */
        
        result = radix_trie_insert(&trie, prefix, prefix_len, &rules[i], sizeof(rules[i]));
        if (result != RADIX_TRIE_SUCCESS) {
            printf("Failed to insert prefix %d\n", i);
            print_test_result("Insert many prefixes", false);
            return false;
        }
    }
    print_test_result("Insert many prefixes", true);
    
    /* Test 2: Verify statistics */
    uint16_t total_nodes;
    uint32_t total_prefixes;
    uint32_t max_depth;
    
    result = radix_trie_get_stats(&trie, &total_nodes, &total_prefixes, &max_depth);
    if (result != RADIX_TRIE_SUCCESS || total_prefixes != num_prefixes) {
        print_test_result("Statistics after bulk insert", false);
        return false;
    }
    print_test_result("Statistics after bulk insert", true);
    
    printf("  Final stats: %u nodes, %u prefixes, depth %u\n", 
           total_nodes, total_prefixes, max_depth);
    
    /* Test 3: Perform many LPM lookups */
    printf("Performing %d LPM lookups...\n", num_prefixes);
    
    radix_trie_lookup_result_t lookup_result;
    int successful_lookups = 0;
    
    for (int i = 0; i < num_prefixes; i++) {
        uint32_t test_addr = ((uint32_t)i << 16) | (i & 0xFF) | 0x100;
        
        result = radix_trie_lookup_lpm(&trie, test_addr, &lookup_result);
        if (result == RADIX_TRIE_SUCCESS && lookup_result.found) {
            successful_lookups++;
        }
    }
    
    if (successful_lookups < num_prefixes / 2) {
        print_test_result("Bulk LPM lookups", false);
        return false;
    }
    print_test_result("Bulk LPM lookups", true);
    
    printf("  Successful lookups: %d/%d\n", successful_lookups, num_prefixes);
    
    /* Cleanup */
    radix_trie_cleanup(&trie);
    
    printf("\n");
    return true;
}