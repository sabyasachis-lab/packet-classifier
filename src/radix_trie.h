#ifndef RADIX_TRIE_H
#define RADIX_TRIE_H

#include <stdint.h>
#include <stdbool.h>

/* Maximum number of nodes for IPv4 radix trie */
#define RADIX_TRIE_MAX_NODES 10000
#define RADIX_TRIE_IPV4_BITS 32
#define RADIX_TRIE_CHILDREN 2  /* Binary trie: 0 and 1 */

/* Forward declarations */
typedef struct radix_trie_node radix_trie_node_t;
typedef struct radix_trie radix_trie_t;

/* Radix trie node structure */
struct radix_trie_node {
    /* Node identifier - index in the node pool */
    uint16_t node_id;
    
    /* Prefix information */
    uint32_t prefix;        /* The IP prefix stored at this node */
    uint8_t prefix_len;     /* Length of the prefix (0-32 for IPv4) */
    
    /* Children indices (RADIX_TRIE_INVALID_NODE if no child) */
    uint16_t children[RADIX_TRIE_CHILDREN];
    
    /* Data associated with this prefix */
    void *data;             /* User data pointer */
    uint32_t data_size;     /* Size of user data */
    
    /* Node status */
    bool is_leaf;           /* True if this node represents a complete prefix */
    bool is_allocated;      /* True if this node is in use */
};

/* Radix trie structure */
struct radix_trie {
    /* Node pool for array-based storage */
    radix_trie_node_t nodes[RADIX_TRIE_MAX_NODES];
    
    /* Root node index */
    uint16_t root;
    
    /* Node allocation tracking */
    uint16_t next_free_node;    /* Next available node index */
    uint16_t total_nodes;       /* Total number of allocated nodes */
    
    /* Statistics */
    uint32_t total_prefixes;    /* Number of prefixes stored */
    uint32_t max_depth;         /* Maximum depth reached */
};

/* Special node identifier for invalid/null nodes */
#define RADIX_TRIE_INVALID_NODE ((uint16_t)0xFFFF)

/* Return codes */
typedef enum {
    RADIX_TRIE_SUCCESS = 0,
    RADIX_TRIE_ERROR_NULL_POINTER,
    RADIX_TRIE_ERROR_INVALID_PREFIX,
    RADIX_TRIE_ERROR_NODE_POOL_FULL,
    RADIX_TRIE_ERROR_NODE_NOT_FOUND,
    RADIX_TRIE_ERROR_INVALID_PREFIX_LENGTH,
    RADIX_TRIE_ERROR_MEMORY_ALLOCATION
} radix_trie_result_t;

/* Lookup result structure */
typedef struct {
    bool found;                 /* True if prefix was found */
    uint32_t matched_prefix;    /* The matched prefix */
    uint8_t matched_prefix_len; /* Length of matched prefix */
    void *data;                 /* Associated data */
    uint32_t data_size;         /* Size of associated data */
    uint16_t node_id;          /* Node where match was found */
} radix_trie_lookup_result_t;

/* Function prototypes */

/**
 * Initialize a radix trie
 * @param trie Pointer to the trie structure to initialize
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_init(radix_trie_t *trie);

/**
 * Clean up a radix trie and free resources
 * @param trie Pointer to the trie to cleanup
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_cleanup(radix_trie_t *trie);

/**
 * Insert a prefix into the radix trie
 * @param trie Pointer to the trie
 * @param prefix The IP prefix to insert (in host byte order)
 * @param prefix_len Length of the prefix in bits (0-32)
 * @param data User data to associate with this prefix
 * @param data_size Size of the user data
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_insert(radix_trie_t *trie, 
                                     uint32_t prefix, 
                                     uint8_t prefix_len,
                                     void *data,
                                     uint32_t data_size);

/**
 * Perform exact prefix lookup
 * @param trie Pointer to the trie
 * @param prefix The IP prefix to look up
 * @param prefix_len Length of the prefix
 * @param result Pointer to store the lookup result
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_lookup_exact(const radix_trie_t *trie,
                                           uint32_t prefix,
                                           uint8_t prefix_len,
                                           radix_trie_lookup_result_t *result);

/**
 * Perform longest prefix match lookup
 * @param trie Pointer to the trie
 * @param address The IP address to look up
 * @param result Pointer to store the lookup result
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_lookup_lpm(const radix_trie_t *trie,
                                         uint32_t address,
                                         radix_trie_lookup_result_t *result);

/**
 * Delete a prefix from the radix trie
 * @param trie Pointer to the trie
 * @param prefix The IP prefix to delete
 * @param prefix_len Length of the prefix
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_delete(radix_trie_t *trie,
                                     uint32_t prefix,
                                     uint8_t prefix_len);

/**
 * Get statistics about the trie
 * @param trie Pointer to the trie
 * @param total_nodes Pointer to store total node count
 * @param total_prefixes Pointer to store total prefix count
 * @param max_depth Pointer to store maximum depth
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_get_stats(const radix_trie_t *trie,
                                        uint16_t *total_nodes,
                                        uint32_t *total_prefixes,
                                        uint32_t *max_depth);

/**
 * Convert IPv4 address string to uint32_t
 * @param ip_str IP address string (e.g., "192.168.1.1")
 * @param result Pointer to store the converted address
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_str_to_ipv4(const char *ip_str, uint32_t *result);

/**
 * Convert uint32_t to IPv4 address string
 * @param address IP address in host byte order
 * @param buffer Buffer to store the string (minimum 16 bytes)
 * @param buffer_size Size of the buffer
 * @return RADIX_TRIE_SUCCESS on success, error code otherwise
 */
radix_trie_result_t radix_trie_ipv4_to_str(uint32_t address, 
                                          char *buffer, 
                                          size_t buffer_size);

#endif /* RADIX_TRIE_H */