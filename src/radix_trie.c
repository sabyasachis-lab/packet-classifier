#include "radix_trie.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>

/* Internal helper functions */
static uint16_t radix_trie_allocate_node(radix_trie_t *trie);
static void radix_trie_free_node(radix_trie_t *trie, uint16_t node_id);
static radix_trie_node_t *radix_trie_get_node(radix_trie_t *trie, uint16_t node_id);
static const radix_trie_node_t *radix_trie_get_node_const(const radix_trie_t *trie, uint16_t node_id);
static uint8_t radix_trie_get_bit(uint32_t value, uint8_t bit_pos);
static uint32_t radix_trie_mask_prefix(uint32_t prefix, uint8_t prefix_len);

radix_trie_result_t radix_trie_init(radix_trie_t *trie) {
    if (!trie) {
        return RADIX_TRIE_ERROR_NULL_POINTER;
    }
    
    /* Initialize all nodes as free */
    memset(trie->nodes, 0, sizeof(trie->nodes));
    for (uint16_t i = 0; i < RADIX_TRIE_MAX_NODES; i++) {
        trie->nodes[i].node_id = i;
        trie->nodes[i].is_allocated = false;
        trie->nodes[i].children[0] = RADIX_TRIE_INVALID_NODE;
        trie->nodes[i].children[1] = RADIX_TRIE_INVALID_NODE;
    }
    
    /* Allocate root node */
    trie->root = radix_trie_allocate_node(trie);
    if (trie->root == RADIX_TRIE_INVALID_NODE) {
        return RADIX_TRIE_ERROR_NODE_POOL_FULL;
    }
    
    /* Initialize root node */
    radix_trie_node_t *root_node = radix_trie_get_node(trie, trie->root);
    root_node->prefix = 0;
    root_node->prefix_len = 0;
    root_node->is_leaf = false;
    root_node->data = NULL;
    root_node->data_size = 0;
    
    /* Initialize trie statistics */
    trie->total_prefixes = 0;
    trie->max_depth = 0;
    
    return RADIX_TRIE_SUCCESS;
}

radix_trie_result_t radix_trie_cleanup(radix_trie_t *trie) {
    if (!trie) {
        return RADIX_TRIE_ERROR_NULL_POINTER;
    }
    
    /* Mark all nodes as free */
    for (uint16_t i = 0; i < RADIX_TRIE_MAX_NODES; i++) {
        trie->nodes[i].is_allocated = false;
        trie->nodes[i].data = NULL;
        trie->nodes[i].data_size = 0;
    }
    
    trie->root = RADIX_TRIE_INVALID_NODE;
    trie->next_free_node = 0;
    trie->total_nodes = 0;
    trie->total_prefixes = 0;
    trie->max_depth = 0;
    
    return RADIX_TRIE_SUCCESS;
}

radix_trie_result_t radix_trie_insert(radix_trie_t *trie, 
                                     uint32_t prefix, 
                                     uint8_t prefix_len,
                                     void *data,
                                     uint32_t data_size) {
    if (!trie) {
        return RADIX_TRIE_ERROR_NULL_POINTER;
    }
    
    if (prefix_len > RADIX_TRIE_IPV4_BITS) {
        return RADIX_TRIE_ERROR_INVALID_PREFIX_LENGTH;
    }
    
    /* Mask the prefix to ensure only relevant bits are set */
    prefix = radix_trie_mask_prefix(prefix, prefix_len);
    
    uint16_t current_node_id = trie->root;
    uint32_t current_depth = 0;
    
    /* Traverse the trie bit by bit */
    for (uint8_t bit_pos = 0; bit_pos < prefix_len; bit_pos++) {
        radix_trie_node_t *current_node = radix_trie_get_node(trie, current_node_id);
        if (!current_node) {
            return RADIX_TRIE_ERROR_NODE_NOT_FOUND;
        }
        
        /* Get the bit at the current position (MSB first) */
        uint8_t bit = radix_trie_get_bit(prefix, RADIX_TRIE_IPV4_BITS - 1 - bit_pos);
        
        /* Check if child exists */
        if (current_node->children[bit] == RADIX_TRIE_INVALID_NODE) {
            /* Allocate new child node */
            uint16_t new_node_id = radix_trie_allocate_node(trie);
            if (new_node_id == RADIX_TRIE_INVALID_NODE) {
                return RADIX_TRIE_ERROR_NODE_POOL_FULL;
            }
            
            current_node->children[bit] = new_node_id;
            
            /* Initialize the new node */
            radix_trie_node_t *new_node = radix_trie_get_node(trie, new_node_id);
            new_node->prefix = radix_trie_mask_prefix(prefix, bit_pos + 1);
            new_node->prefix_len = bit_pos + 1;
            new_node->is_leaf = false;
            new_node->data = NULL;
            new_node->data_size = 0;
        }
        
        current_node_id = current_node->children[bit];
        current_depth++;
    }
    
    /* Mark the final node as a leaf and store data */
    radix_trie_node_t *final_node = radix_trie_get_node(trie, current_node_id);
    if (!final_node) {
        return RADIX_TRIE_ERROR_NODE_NOT_FOUND;
    }
    
    final_node->prefix = prefix;
    final_node->prefix_len = prefix_len;
    final_node->is_leaf = true;
    final_node->data = data;
    final_node->data_size = data_size;
    
    /* Update statistics */
    trie->total_prefixes++;
    if (current_depth > trie->max_depth) {
        trie->max_depth = current_depth;
    }
    
    return RADIX_TRIE_SUCCESS;
}

radix_trie_result_t radix_trie_lookup_exact(const radix_trie_t *trie,
                                           uint32_t prefix,
                                           uint8_t prefix_len,
                                           radix_trie_lookup_result_t *result) {
    if (!trie || !result) {
        return RADIX_TRIE_ERROR_NULL_POINTER;
    }
    
    if (prefix_len > RADIX_TRIE_IPV4_BITS) {
        return RADIX_TRIE_ERROR_INVALID_PREFIX_LENGTH;
    }
    
    /* Initialize result */
    memset(result, 0, sizeof(*result));
    
    /* Mask the prefix */
    prefix = radix_trie_mask_prefix(prefix, prefix_len);
    
    uint16_t current_node_id = trie->root;
    
    /* Traverse the trie bit by bit */
    for (uint8_t bit_pos = 0; bit_pos < prefix_len; bit_pos++) {
        const radix_trie_node_t *current_node = radix_trie_get_node_const(trie, current_node_id);
        if (!current_node) {
            return RADIX_TRIE_ERROR_NODE_NOT_FOUND;
        }
        
        /* Get the bit at the current position (MSB first) */
        uint8_t bit = radix_trie_get_bit(prefix, RADIX_TRIE_IPV4_BITS - 1 - bit_pos);
        
        /* Check if child exists */
        if (current_node->children[bit] == RADIX_TRIE_INVALID_NODE) {
            /* Prefix not found */
            result->found = false;
            return RADIX_TRIE_SUCCESS;
        }
        
        current_node_id = current_node->children[bit];
    }
    
    /* Check if the final node is a leaf with matching prefix */
    const radix_trie_node_t *final_node = radix_trie_get_node_const(trie, current_node_id);
    if (!final_node) {
        return RADIX_TRIE_ERROR_NODE_NOT_FOUND;
    }
    
    if (final_node->is_leaf && 
        final_node->prefix == prefix && 
        final_node->prefix_len == prefix_len) {
        result->found = true;
        result->matched_prefix = final_node->prefix;
        result->matched_prefix_len = final_node->prefix_len;
        result->data = final_node->data;
        result->data_size = final_node->data_size;
        result->node_id = current_node_id;
    } else {
        result->found = false;
    }
    
    return RADIX_TRIE_SUCCESS;
}

radix_trie_result_t radix_trie_lookup_lpm(const radix_trie_t *trie,
                                         uint32_t address,
                                         radix_trie_lookup_result_t *result) {
    if (!trie || !result) {
        return RADIX_TRIE_ERROR_NULL_POINTER;
    }
    
    /* Initialize result */
    memset(result, 0, sizeof(*result));
    
    uint16_t current_node_id = trie->root;
    uint16_t best_match_node_id = RADIX_TRIE_INVALID_NODE;
    
    /* Start from the root and traverse as far as possible */
    for (uint8_t bit_pos = 0; bit_pos < RADIX_TRIE_IPV4_BITS; bit_pos++) {
        const radix_trie_node_t *current_node = radix_trie_get_node_const(trie, current_node_id);
        if (!current_node) {
            break;
        }
        
        /* If this node is a leaf, it's a potential match */
        if (current_node->is_leaf) {
            best_match_node_id = current_node_id;
        }
        
        /* Get the bit at the current position (MSB first) */
        uint8_t bit = radix_trie_get_bit(address, RADIX_TRIE_IPV4_BITS - 1 - bit_pos);
        
        /* Check if child exists */
        if (current_node->children[bit] == RADIX_TRIE_INVALID_NODE) {
            /* No more path to follow */
            break;
        }
        
        current_node_id = current_node->children[bit];
    }
    
    /* Check the final node as well */
    if (current_node_id != RADIX_TRIE_INVALID_NODE) {
        const radix_trie_node_t *final_node = radix_trie_get_node_const(trie, current_node_id);
        if (final_node && final_node->is_leaf) {
            best_match_node_id = current_node_id;
        }
    }
    
    /* Fill result with best match */
    if (best_match_node_id != RADIX_TRIE_INVALID_NODE) {
        const radix_trie_node_t *best_node = radix_trie_get_node_const(trie, best_match_node_id);
        if (best_node) {
            result->found = true;
            result->matched_prefix = best_node->prefix;
            result->matched_prefix_len = best_node->prefix_len;
            result->data = best_node->data;
            result->data_size = best_node->data_size;
            result->node_id = best_match_node_id;
        }
    } else {
        result->found = false;
    }
    
    return RADIX_TRIE_SUCCESS;
}

radix_trie_result_t radix_trie_get_stats(const radix_trie_t *trie,
                                        uint16_t *total_nodes,
                                        uint32_t *total_prefixes,
                                        uint32_t *max_depth) {
    if (!trie) {
        return RADIX_TRIE_ERROR_NULL_POINTER;
    }
    
    if (total_nodes) {
        *total_nodes = trie->total_nodes;
    }
    
    if (total_prefixes) {
        *total_prefixes = trie->total_prefixes;
    }
    
    if (max_depth) {
        *max_depth = trie->max_depth;
    }
    
    return RADIX_TRIE_SUCCESS;
}

radix_trie_result_t radix_trie_str_to_ipv4(const char *ip_str, uint32_t *result) {
    if (!ip_str || !result) {
        return RADIX_TRIE_ERROR_NULL_POINTER;
    }
    
    struct in_addr addr;
    if (inet_aton(ip_str, &addr) == 0) {
        return RADIX_TRIE_ERROR_INVALID_PREFIX;
    }
    
    *result = ntohl(addr.s_addr);
    return RADIX_TRIE_SUCCESS;
}

radix_trie_result_t radix_trie_ipv4_to_str(uint32_t address, 
                                          char *buffer, 
                                          size_t buffer_size) {
    if (!buffer || buffer_size < 16) {
        return RADIX_TRIE_ERROR_NULL_POINTER;
    }
    
    struct in_addr addr;
    addr.s_addr = htonl(address);
    
    if (inet_ntop(AF_INET, &addr, buffer, buffer_size) == NULL) {
        return RADIX_TRIE_ERROR_INVALID_PREFIX;
    }
    
    return RADIX_TRIE_SUCCESS;
}

/* Internal helper function implementations */

static uint16_t radix_trie_allocate_node(radix_trie_t *trie) {
    if (!trie || trie->total_nodes >= RADIX_TRIE_MAX_NODES) {
        return RADIX_TRIE_INVALID_NODE;
    }
    
    /* Find next free node */
    for (uint16_t i = trie->next_free_node; i < RADIX_TRIE_MAX_NODES; i++) {
        if (!trie->nodes[i].is_allocated) {
            trie->nodes[i].is_allocated = true;
            trie->nodes[i].children[0] = RADIX_TRIE_INVALID_NODE;
            trie->nodes[i].children[1] = RADIX_TRIE_INVALID_NODE;
            trie->total_nodes++;
            trie->next_free_node = i + 1;
            return i;
        }
    }
    
    /* Wrap around if necessary */
    for (uint16_t i = 0; i < trie->next_free_node; i++) {
        if (!trie->nodes[i].is_allocated) {
            trie->nodes[i].is_allocated = true;
            trie->nodes[i].children[0] = RADIX_TRIE_INVALID_NODE;
            trie->nodes[i].children[1] = RADIX_TRIE_INVALID_NODE;
            trie->total_nodes++;
            trie->next_free_node = i + 1;
            return i;
        }
    }
    
    return RADIX_TRIE_INVALID_NODE;
}

static void radix_trie_free_node(radix_trie_t *trie, uint16_t node_id) {
    if (!trie || node_id >= RADIX_TRIE_MAX_NODES) {
        return;
    }
    
    if (trie->nodes[node_id].is_allocated) {
        trie->nodes[node_id].is_allocated = false;
        trie->nodes[node_id].data = NULL;
        trie->nodes[node_id].data_size = 0;
        trie->total_nodes--;
        
        if (node_id < trie->next_free_node) {
            trie->next_free_node = node_id;
        }
    }
}

static radix_trie_node_t *radix_trie_get_node(radix_trie_t *trie, uint16_t node_id) {
    if (!trie || node_id >= RADIX_TRIE_MAX_NODES || node_id == RADIX_TRIE_INVALID_NODE) {
        return NULL;
    }
    
    if (!trie->nodes[node_id].is_allocated) {
        return NULL;
    }
    
    return &trie->nodes[node_id];
}

static const radix_trie_node_t *radix_trie_get_node_const(const radix_trie_t *trie, uint16_t node_id) {
    if (!trie || node_id >= RADIX_TRIE_MAX_NODES || node_id == RADIX_TRIE_INVALID_NODE) {
        return NULL;
    }
    
    if (!trie->nodes[node_id].is_allocated) {
        return NULL;
    }
    
    return &trie->nodes[node_id];
}

static uint8_t radix_trie_get_bit(uint32_t value, uint8_t bit_pos) {
    return (value >> bit_pos) & 1;
}

static uint32_t radix_trie_mask_prefix(uint32_t prefix, uint8_t prefix_len) {
    if (prefix_len == 0) {
        return 0;
    }
    
    if (prefix_len >= RADIX_TRIE_IPV4_BITS) {
        return prefix;
    }
    
    uint32_t mask = ~((1U << (RADIX_TRIE_IPV4_BITS - prefix_len)) - 1);
    return prefix & mask;
}