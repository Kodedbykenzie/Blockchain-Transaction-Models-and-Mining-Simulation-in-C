/*
 * Blockchain-Based Attendance System - Formative 2
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h>
/* Self-contained SHA-256 (no external dependency) */
#include <stdint.h>
typedef struct { uint8_t data[64]; uint32_t datalen; uint64_t bitlen; uint32_t state[8]; } SHA256_CTX2;
static const uint32_t K256[64]={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define RR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void sha256_transform(SHA256_CTX2*c,const uint8_t*d){
 uint32_t a,b,e,f,g,h,t1,t2,m[64]; int i;
 for(i=0;i<16;i++)m[i]=((uint32_t)d[i*4]<<24)|((uint32_t)d[i*4+1]<<16)|((uint32_t)d[i*4+2]<<8)|(uint32_t)d[i*4+3];
 for(;i<64;i++){uint32_t s0=RR(m[i-15],7)^RR(m[i-15],18)^(m[i-15]>>3);uint32_t s1=RR(m[i-2],17)^RR(m[i-2],19)^(m[i-2]>>10);m[i]=m[i-16]+s0+m[i-7]+s1;}
 a=c->state[0];b=c->state[1];uint32_t cc=c->state[2];uint32_t dd=c->state[3];e=c->state[4];f=c->state[5];g=c->state[6];h=c->state[7];
 for(i=0;i<64;i++){uint32_t S1=RR(e,6)^RR(e,11)^RR(e,25);uint32_t ch=(e&f)^(~e&g);t1=h+S1+ch+K256[i]+m[i];uint32_t S0=RR(a,2)^RR(a,13)^RR(a,22);uint32_t maj=(a&b)^(a&cc)^(b&cc);t2=S0+maj;h=g;g=f;f=e;e=dd+t1;dd=cc;cc=b;b=a;a=t1+t2;}
 c->state[0]+=a;c->state[1]+=b;c->state[2]+=cc;c->state[3]+=dd;c->state[4]+=e;c->state[5]+=f;c->state[6]+=g;c->state[7]+=h;
}
static void sha256_init(SHA256_CTX2*c){c->datalen=0;c->bitlen=0;c->state[0]=0x6a09e667;c->state[1]=0xbb67ae85;c->state[2]=0x3c6ef372;c->state[3]=0xa54ff53a;c->state[4]=0x510e527f;c->state[5]=0x9b05688c;c->state[6]=0x1f83d9ab;c->state[7]=0x5be0cd19;}
static void sha256_update(SHA256_CTX2*c,const uint8_t*d,size_t l){for(size_t i=0;i<l;i++){c->data[c->datalen]=d[i];c->datalen++;if(c->datalen==64){sha256_transform(c,c->data);c->bitlen+=512;c->datalen=0;}}}
static void sha256_final(SHA256_CTX2*c,uint8_t*h){uint32_t i=c->datalen;c->data[i++]=0x80;if(i>56){while(i<64)c->data[i++]=0;sha256_transform(c,c->data);i=0;}while(i<56)c->data[i++]=0;c->bitlen+=c->datalen*8;c->data[63]=c->bitlen;c->data[62]=c->bitlen>>8;c->data[61]=c->bitlen>>16;c->data[60]=c->bitlen>>24;c->data[59]=c->bitlen>>32;c->data[58]=c->bitlen>>40;c->data[57]=c->bitlen>>48;c->data[56]=c->bitlen>>56;sha256_transform(c,c->data);for(i=0;i<4;i++){h[i]=(c->state[0]>>(24-i*8))&0xff;h[i+4]=(c->state[1]>>(24-i*8))&0xff;h[i+8]=(c->state[2]>>(24-i*8))&0xff;h[i+12]=(c->state[3]>>(24-i*8))&0xff;h[i+16]=(c->state[4]>>(24-i*8))&0xff;h[i+20]=(c->state[5]>>(24-i*8))&0xff;h[i+24]=(c->state[6]>>(24-i*8))&0xff;h[i+28]=(c->state[7]>>(24-i*8))&0xff;}}
#define SHA256_DIGEST_LENGTH 32

/* =========================================================
 * CONSTANTS & CONFIGURATION
 * ========================================================= */
#define MAX_STUDENTS        10
#define MAX_PENDING         50
#define MAX_UTXO            200
#define MAX_TX_HISTORY      100
#define HASH_LEN            65       /* 64 hex chars + null */
#define DEFAULT_DIFFICULTY  2
#define TOKEN_PRESENT       10
#define TOKEN_LATE          5
#define TOKEN_ABSENT        0
#define TX_FEE              1        /* fixed fee per transaction */
#define POOL_FEE_PERCENT    2        /* 2% pool fee */
#define BLOCK_REWARD        5        /* miner reward per block */
#define NUM_POOL_MINERS     4

/* Model selection */
#define MODEL_UTXO    1
#define MODEL_ACCOUNT 2

/* =========================================================
 * DATA STRUCTURES
 * ========================================================= */

/* --- Attendance block (extends Formative 1) --- */
typedef struct Block {
    int           index;
    char          student_id[16];
    char          student_name[64];
    char          course[32];
    char          status[16];       /* PRESENT, LATE, ABSENT */
    time_t        timestamp;
    int           token_reward;     /* NEW: 10/5/0 */
    char          tx_id[HASH_LEN];  /* NEW: SHA-256 of reward tx */
    char          prev_hash[HASH_LEN];
    char          hash[HASH_LEN];
    char          signature[HASH_LEN]; /* simulated digital sig */
    int           nonce;
    struct Block *next;
} Block;

/* --- UTXO model --- */
typedef struct UTXO {
    char  tx_id[HASH_LEN];
    int   output_index;
    char  owner[16];
    int   amount;
    int   spent;
} UTXO;

/* --- Account-based model --- */
typedef struct TxHistoryNode {
    char   sender[16];
    char   recipient[16];
    int    amount;
    int    fee;
    int    nonce;
    time_t timestamp;
    struct TxHistoryNode *next;
} TxHistoryNode;

typedef struct Account {
    char           student_id[16];
    char           name[64];
    int            balance;
    int            nonce;           /* increments per outgoing tx */
    TxHistoryNode *history;
} Account;

/* --- Student registry --- */
typedef struct Student {
    char id[16];
    char name[64];
    char course[32];
} Student;

/* =========================================================
 * GLOBALS
 * ========================================================= */
static int      difficulty   = DEFAULT_DIFFICULTY;
static int      tx_model     = MODEL_UTXO;
static int      utxo_count   = 0;
static int      utxo_id_seq  = 0;   /* for generating unique tx IDs */
static UTXO     utxo_set[MAX_UTXO];
static Account  accounts[MAX_STUDENTS];
static Block   *chain_head   = NULL;
static Block   *chain_tail   = NULL;
static int      chain_len    = 0;
static Block   *pending[MAX_PENDING];
static int      pending_count = 0;

static Student registry[MAX_STUDENTS] = {
    {"S001", "Alice Uwimana",    "CS301"},
    {"S002", "Bob Nkurunziza",   "CS301"},
    {"S003", "Carol Mukamana",   "CS301"},
    {"S004", "David Habimana",   "CS301"},
    {"S005", "Eve Ingabire",     "CS301"},
};
static int student_count = 5;

/* =========================================================
 * SHA-256 HELPERS
 * ========================================================= */
static void sha256_hex(const char *input, char *out_hex) {
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_CTX2 ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)input, strlen(input));
    sha256_final(&ctx, digest);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        sprintf(out_hex + i * 2, "%02x", digest[i]);
    out_hex[64] = '\0';
}

/* Check if hash starts with `difficulty` leading zeros */
static int meets_difficulty(const char *hash, int diff) {
    for (int i = 0; i < diff; i++)
        if (hash[i] != '0') return 0;
    return 1;
}

/* =========================================================
 * BLOCK OPERATIONS
 * ========================================================= */
static void compute_block_hash(Block *b, char *out) {
    char buf[512];
    snprintf(buf, sizeof(buf), "%d%s%s%s%s%ld%d%s%s%d",
        b->index, b->student_id, b->student_name, b->course,
        b->status, (long)b->timestamp, b->token_reward,
        b->tx_id, b->prev_hash, b->nonce);
    sha256_hex(buf, out);
}

/* Mine a single block: increment nonce until PoW is satisfied */
static int mine_block(Block *b, int diff) {
    char hash[HASH_LEN];
    int attempts = 0;
    b->nonce = 0;
    do {
        b->nonce++;
        attempts++;
        compute_block_hash(b, hash);
    } while (!meets_difficulty(hash, diff));
    memcpy(b->hash, hash, HASH_LEN);
    return attempts;
}

static Block *create_pending_block(const char *sid, const char *name,
                                   const char *course, const char *status) {
    Block *b = (Block *)calloc(1, sizeof(Block));
    if (!b) { fprintf(stderr, "malloc failed\n"); exit(1); }

    /* Find prev hash */
    const char *prev = chain_tail ? chain_tail->hash : "0000000000000000000000000000000000000000000000000000000000000000";

    b->index = chain_len + pending_count;
    strncpy(b->student_id,   sid,    sizeof(b->student_id)   - 1);
    strncpy(b->student_name, name,   sizeof(b->student_name) - 1);
    strncpy(b->course,       course, sizeof(b->course)        - 1);
    strncpy(b->status,       status, sizeof(b->status)        - 1);
    b->timestamp    = time(NULL);
    b->token_reward = strcmp(status, "PRESENT") == 0 ? TOKEN_PRESENT :
                      strcmp(status, "LATE")    == 0 ? TOKEN_LATE    : TOKEN_ABSENT;
    strncpy(b->prev_hash, prev, HASH_LEN);

    /* Generate tx_id as SHA-256 of (student_id + amount + timestamp) */
    if (b->token_reward > 0) {
        char tx_data[128];
        snprintf(tx_data, sizeof(tx_data), "%s%d%ld%d",
                 sid, b->token_reward, (long)b->timestamp, utxo_id_seq++);
        sha256_hex(tx_data, b->tx_id);
    } else {
        memset(b->tx_id, '0', 64);
        b->tx_id[64] = '\0';
    }

    /* Simulated signature: sha256(student_id + status + tx_id) */
    char sig_data[256];
    snprintf(sig_data, sizeof(sig_data), "%s%s%s", sid, status, b->tx_id);
    sha256_hex(sig_data, b->signature);

    /* Placeholder hash (unmined) */
    compute_block_hash(b, b->hash);
    b->next = NULL;
    return b;
}

/* Append mined block to chain */
static void append_to_chain(Block *b) {
    if (!chain_head) {
        chain_head = chain_tail = b;
    } else {
        chain_tail->next = b;
        chain_tail = b;
    }
    chain_len++;
}

/* =========================================================
 * TRANSACTION MODELS
 * ========================================================= */

/* --- UTXO helpers --- */
static void utxo_credit(const char *owner, int amount, const char *tx_id, int out_idx) {
    if (utxo_count >= MAX_UTXO) { fprintf(stderr, "UTXO set full\n"); return; }
    UTXO *u = &utxo_set[utxo_count++];
    strncpy(u->tx_id, tx_id, HASH_LEN - 1);
    strncpy(u->owner, owner, sizeof(u->owner) - 1);
    u->output_index = out_idx;
    u->amount       = amount;
    u->spent        = 0;
}

static int utxo_balance(const char *owner) {
    int bal = 0;
    for (int i = 0; i < utxo_count; i++)
        if (!utxo_set[i].spent && strcmp(utxo_set[i].owner, owner) == 0)
            bal += utxo_set[i].amount;
    return bal;
}

/* Apply UTXO reward after confirmed block */
static void utxo_apply_reward(Block *b) {
    if (b->token_reward == 0) return;
    int net = b->token_reward - TX_FEE;
    if (net <= 0) return;
    utxo_credit(b->student_id, net, b->tx_id, 0);
}

/* Manual UTXO spend */
static int utxo_spend(const char *from, const char *to, int amount) {
    int total_needed = amount + TX_FEE;
    int collected    = 0;
    char new_tx[HASH_LEN];
    char tx_data[128];
    snprintf(tx_data, sizeof(tx_data), "%s%s%d%ld", from, to, amount, (long)time(NULL));
    sha256_hex(tx_data, new_tx);

    /* Mark UTXOs as spent to cover total_needed */
    for (int i = 0; i < utxo_count && collected < total_needed; i++) {
        if (!utxo_set[i].spent && strcmp(utxo_set[i].owner, from) == 0) {
            utxo_set[i].spent = 1;
            collected += utxo_set[i].amount;
        }
    }
    if (collected < total_needed) {
        fprintf(stderr, "  [UTXO] Insufficient funds: have %d, need %d\n", collected, total_needed);
        /* Un-spend marked UTXOs */
        for (int i = 0; i < utxo_count; i++)
            if (utxo_set[i].spent && strcmp(utxo_set[i].owner, from) == 0)
                utxo_set[i].spent = 0; /* simplified rollback */
        return 0;
    }
    /* Credit recipient */
    utxo_credit(to, amount, new_tx, 0);
    /* Change back to sender */
    int change = collected - total_needed;
    if (change > 0)
        utxo_credit(from, change, new_tx, 1);
    printf("  [UTXO] Transfer %d coins from %s to %s (fee %d, change %d)\n",
           amount, from, to, TX_FEE, change);
    return 1;
}

static void print_utxo_set(void) {
    printf("\n  %-20s %-8s %-6s %s\n", "TX_ID (prefix)", "Owner", "Amount", "Spent");
    printf("  %-20s %-8s %-6s %s\n",   "--------------------", "--------", "------", "-----");
    for (int i = 0; i < utxo_count; i++) {
        printf("  %.20s... %-8s %-6d %s\n",
               utxo_set[i].tx_id, utxo_set[i].owner,
               utxo_set[i].amount, utxo_set[i].spent ? "YES" : "no");
    }
}

/* --- Account model helpers --- */
static Account *find_account(const char *sid) {
    for (int i = 0; i < student_count; i++)
        if (strcmp(accounts[i].student_id, sid) == 0)
            return &accounts[i];
    return NULL;
}

static void account_add_history(Account *a, const char *sender,
                                const char *recipient, int amount,
                                int fee, int nonce) {
    TxHistoryNode *node = (TxHistoryNode *)calloc(1, sizeof(TxHistoryNode));
    strncpy(node->sender,    sender,    sizeof(node->sender)    - 1);
    strncpy(node->recipient, recipient, sizeof(node->recipient) - 1);
    node->amount    = amount;
    node->fee       = fee;
    node->nonce     = nonce;
    node->timestamp = time(NULL);
    node->next      = a->history;
    a->history      = node;
}

static void account_apply_reward(Block *b) {
    if (b->token_reward == 0) return;
    Account *a = find_account(b->student_id);
    if (!a) return;
    int net = b->token_reward - TX_FEE;
    if (net <= 0) return;
    a->balance += net;
    account_add_history(a, "SYSTEM", b->student_id, b->token_reward, TX_FEE, a->nonce);
}

static int account_transfer(const char *from_id, const char *to_id, int amount, int expected_nonce) {
    Account *from = find_account(from_id);
    Account *to   = find_account(to_id);
    if (!from || !to) { printf("  [Account] Unknown account\n"); return 0; }
    if (from->nonce != expected_nonce) {
        printf("  [Account] Nonce mismatch: expected %d, got %d\n", from->nonce, expected_nonce);
        return 0;
    }
    if (from->balance < amount + TX_FEE) {
        printf("  [Account] Insufficient balance: have %d, need %d\n",
               from->balance, amount + TX_FEE);
        return 0;
    }
    from->balance -= (amount + TX_FEE);
    to->balance   += amount;
    account_add_history(from, from_id, to_id, amount, TX_FEE, from->nonce);
    from->nonce++;
    printf("  [Account] Transferred %d coins from %s to %s (nonce %d, fee %d)\n",
           amount, from_id, to_id, from->nonce - 1, TX_FEE);
    return 1;
}

static void print_tx_history(const char *sid) {
    Account *a = find_account(sid);
    if (!a) { printf("  Account not found.\n"); return; }
    printf("\n  Transaction history for %s (%s):\n", sid, a->name);
    printf("  %-10s %-10s %6s %5s %6s  %s\n",
           "From", "To", "Amt", "Fee", "Nonce", "Time");
    TxHistoryNode *n = a->history;
    if (!n) { printf("  (none)\n"); return; }
    while (n) {
        char tbuf[32];
        struct tm *t = localtime(&n->timestamp);
        strftime(tbuf, sizeof(tbuf), "%H:%M:%S", t);
        printf("  %-10s %-10s %6d %5d %6d  %s\n",
               n->sender, n->recipient, n->amount, n->fee, n->nonce, tbuf);
        n = n->next;
    }
}

/* Apply reward after mining (dispatch to correct model) */
static void apply_reward(Block *b) {
    if (tx_model == MODEL_UTXO)    utxo_apply_reward(b);
    else                           account_apply_reward(b);
}

/* =========================================================
 * ATTENDANCE MARKING
 * ========================================================= */
static void mark_attendance(const char *sid, const char *status) {
    /* Find student in registry */
    Student *s = NULL;
    for (int i = 0; i < student_count; i++)
        if (strcmp(registry[i].id, sid) == 0) { s = &registry[i]; break; }
    if (!s) { printf("  Student %s not found.\n", sid); return; }

    if (pending_count >= MAX_PENDING) { printf("  Pending pool full.\n"); return; }

    Block *b = create_pending_block(sid, s->name, s->course, status);
    pending[pending_count++] = b;

    printf("  [PENDING] Block #%d queued: %s (%s) -> %s | reward: %d tokens | tx: %.12s...\n",
           b->index, s->name, sid, status, b->token_reward, b->tx_id);
    if (strcmp(status, "ABSENT") == 0)
        printf("  [INFO] No transaction created for ABSENT student.\n");
}

/* =========================================================
 * MINING IMPLEMENTATIONS
 * ========================================================= */

/* 4.1 Solo mining */
static void mine_solo(void) {
    if (pending_count == 0) { printf("  No pending blocks to mine.\n"); return; }
    printf("\n=== SOLO MINING (difficulty=%d) ===\n", difficulty);
    int total_attempts = 0;
    int total_reward   = 0;

    for (int i = 0; i < pending_count; i++) {
        Block *b = pending[i];
        /* Set prev_hash from chain tail */
        const char *prev = chain_tail ? chain_tail->hash
                         : "0000000000000000000000000000000000000000000000000000000000000000";
        strncpy(b->prev_hash, prev, HASH_LEN);
        b->index = chain_len;

        int attempts = mine_block(b, difficulty);
        total_attempts += attempts;

        apply_reward(b);
        append_to_chain(b);
        total_reward += BLOCK_REWARD;

        printf("  Block #%d mined | Student: %-20s | Status: %-7s | Attempts: %d | Hash: %.16s...\n",
               b->index, b->student_name, b->status, attempts, b->hash);
    }

    printf("  Total hash attempts : %d\n", total_attempts);
    printf("  Miner reward earned : %d coins\n", total_reward);
    pending_count = 0;
}

/* 4.2 Pool mining */
static void mine_pool(void) {
    if (pending_count == 0) { printf("  No pending blocks to mine.\n"); return; }
    printf("\n=== POOL MINING (%d miners, difficulty=%d) ===\n", NUM_POOL_MINERS, difficulty);

    srand((unsigned)time(NULL));

    /* Assign random hash rates */
    int hash_rate[NUM_POOL_MINERS];
    int total_attempts_per_block = 0;
    for (int m = 0; m < NUM_POOL_MINERS; m++) {
        hash_rate[m] = 50 + rand() % 200; /* 50-249 attempts per miner */
        total_attempts_per_block += hash_rate[m];
    }

    int total_blocks_mined = pending_count;
    int gross_reward       = total_blocks_mined * BLOCK_REWARD;
    double pool_fee_amt    = gross_reward * POOL_FEE_PERCENT / 100.0;
    double net_reward      = gross_reward - pool_fee_amt;

    /* Mine all pending blocks (shared effort) */
    int grand_attempts = 0;
    for (int i = 0; i < pending_count; i++) {
        Block *b = pending[i];
        const char *prev = chain_tail ? chain_tail->hash
                         : "0000000000000000000000000000000000000000000000000000000000000000";
        strncpy(b->prev_hash, prev, HASH_LEN);
        b->index = chain_len;
        int att  = mine_block(b, difficulty);
        grand_attempts += att;
        apply_reward(b);
        append_to_chain(b);
    }

    /* Print reward table */
    printf("\n  %-8s %10s %10s %12s\n", "MinerID", "Attempts", "Share%", "Reward");
    printf("  %-8s %10s %10s %12s\n",   "-------", "--------", "------", "------");
    for (int m = 0; m < NUM_POOL_MINERS; m++) {
        double share  = (double)hash_rate[m] / total_attempts_per_block * 100.0;
        double reward = (net_reward / total_blocks_mined) * share / 100.0 * total_blocks_mined;
        printf("  Miner%-3d %10d %9.2f%% %12.4f\n", m + 1, hash_rate[m], share, reward);
    }
    printf("\n  Blocks mined       : %d\n", total_blocks_mined);
    printf("  Gross reward       : %d coins\n", gross_reward);
    printf("  Pool fee (%.0f%%)    : %.2f coins\n", (double)POOL_FEE_PERCENT, pool_fee_amt);
    printf("  Net pool reward    : %.2f coins\n", net_reward);
    printf("  Total PoW attempts : %d\n", grand_attempts);
    pending_count = 0;
}

/* 4.3 Cloud mining */
static void mine_cloud(int rounds) {
    if (rounds < 1 || rounds > 5) { printf("  Rounds must be 1-5.\n"); return; }
    if (pending_count == 0)        { printf("  No pending blocks to mine.\n"); return; }
    printf("\n=== CLOUD MINING (%d rounds, difficulty=%d) ===\n", rounds, difficulty);

    double rental_fee_per_round  = 3.0;  /* cost per round */
    double maint_fee_per_round   = 0.5;  /* maintenance per round */
    double reward_per_round      = (double)(pending_count * BLOCK_REWARD) / rounds;

    double cumulative_reward = 0.0;
    double cumulative_fees   = 0.0;
    int    first_round_done  = 0;

    printf("\n  %-6s %10s %10s %10s %12s\n",
           "Round", "Earned", "Rental", "Maint", "Net Profit");
    printf("  %-6s %10s %10s %10s %12s\n",
           "-----", "------", "------", "-----", "----------");

    for (int r = 1; r <= rounds; r++) {
        double fee = rental_fee_per_round + maint_fee_per_round;
        cumulative_reward += reward_per_round;
        cumulative_fees   += fee;
        double net = cumulative_reward - cumulative_fees;
        printf("  %-6d %10.2f %10.2f %10.2f %12.2f%s\n",
               r, reward_per_round, rental_fee_per_round, maint_fee_per_round, net,
               net < 0 ? "  *** UNPROFITABLE ***" : "");

        /* Mine pending blocks in first round only (for chain integrity) */
        if (!first_round_done) {
            for (int i = 0; i < pending_count; i++) {
                Block *b = pending[i];
                const char *prev = chain_tail ? chain_tail->hash
                                 : "0000000000000000000000000000000000000000000000000000000000000000";
                strncpy(b->prev_hash, prev, HASH_LEN);
                b->index = chain_len;
                mine_block(b, difficulty);
                apply_reward(b);
                append_to_chain(b);
            }
            first_round_done = 1;
        }
    }

    printf("\n  Gross earnings     : %.2f coins\n", cumulative_reward);
    printf("  Total fees paid    : %.2f coins\n", cumulative_fees);
    printf("  Net profit         : %.2f coins\n", cumulative_reward - cumulative_fees);
    if (cumulative_reward - cumulative_fees < 0)
        printf("  [WARNING] Cloud rental was unprofitable overall!\n");

    pending_count = 0;
}

/* =========================================================
 * DISPLAY HELPERS
 * ========================================================= */
static void print_pending_pool(void) {
    printf("\n=== PENDING POOL (%d blocks) ===\n", pending_count);
    if (pending_count == 0) { printf("  (empty)\n"); return; }
    printf("  %-5s %-8s %-20s %-8s %6s  %s\n",
           "#", "ID", "Name", "Status", "Reward", "TX_ID (prefix)");
    printf("  %-5s %-8s %-20s %-8s %6s  %s\n",
           "-----", "--------", "--------------------", "--------", "------", "--------------");
    for (int i = 0; i < pending_count; i++) {
        Block *b = pending[i];
        printf("  %-5d %-8s %-20s %-8s %6d  %.16s...\n",
               i, b->student_id, b->student_name, b->status, b->token_reward, b->tx_id);
    }
}

static void print_chain(void) {
    printf("\n=== CONFIRMED BLOCKCHAIN (%d blocks) ===\n", chain_len);
    Block *b = chain_head;
    while (b) {
        /* Verify signature */
        char expected_sig[HASH_LEN], sig_data[256];
        snprintf(sig_data, sizeof(sig_data), "%s%s%s",
                 b->student_id, b->status, b->tx_id);
        sha256_hex(sig_data, expected_sig);
        int sig_ok = strcmp(expected_sig, b->signature) == 0;

        /* Verify hash integrity */
        char expected_hash[HASH_LEN];
        compute_block_hash(b, expected_hash);
        int hash_ok = strcmp(expected_hash, b->hash) == 0;

        char tbuf[32];
        struct tm *t = localtime(&b->timestamp);
        strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", t);

        printf("  Block #%-3d | %-8s | %-20s | %-7s | %-19s | Reward:%-3d | Sig:%s | Hash:%s | %.16s...\n",
               b->index, b->student_id, b->student_name, b->status, tbuf,
               b->token_reward,
               sig_ok  ? "OK" : "FAIL",
               hash_ok ? "OK" : "FAIL",
               b->hash);
        b = b->next;
    }
}

static void print_balances(void) {
    printf("\n=== STUDENT TOKEN BALANCES (%s model) ===\n",
           tx_model == MODEL_UTXO ? "UTXO" : "Account");
    printf("  %-8s %-20s %8s\n", "ID", "Name", "Balance");
    printf("  %-8s %-20s %8s\n", "--------", "--------------------", "--------");
    for (int i = 0; i < student_count; i++) {
        int bal = (tx_model == MODEL_UTXO)
                  ? utxo_balance(registry[i].id)
                  : accounts[i].balance;
        printf("  %-8s %-20s %8d\n", registry[i].id, registry[i].name, bal);
    }
    if (tx_model == MODEL_UTXO) {
        printf("\n  Full UTXO Set:\n");
        print_utxo_set();
    }
}

/* =========================================================
 * INITIALIZATION
 * ========================================================= */
static void init_accounts(void) {
    for (int i = 0; i < student_count; i++) {
        strncpy(accounts[i].student_id, registry[i].id,   sizeof(accounts[i].student_id)   - 1);
        strncpy(accounts[i].name,       registry[i].name, sizeof(accounts[i].name)          - 1);
        accounts[i].balance = 0;
        accounts[i].nonce   = 0;
        accounts[i].history = NULL;
    }
}

/* =========================================================
 * INTERACTIVE MENU
 * ========================================================= */
static void print_menu(void) {
    printf("\n╔══════════════════════════════════════════════════╗\n");
    printf("║     BLOCKCHAIN ATTENDANCE SYSTEM - F2            ║\n");
    printf("║  Model: %-8s | Difficulty: %d                ║\n",
           tx_model == MODEL_UTXO ? "UTXO" : "Account", difficulty);
    printf("╠══════════════════════════════════════════════════╣\n");
    printf("║  1. Mark Attendance                              ║\n");
    printf("║  2. View Pending Pool                            ║\n");
    printf("║  3. Mine Pending Blocks (Solo)                   ║\n");
    printf("║  4. Mine Pending Blocks (Pool)                   ║\n");
    printf("║  5. Mine Pending Blocks (Cloud)                  ║\n");
    printf("║  6. View Confirmed Blockchain                    ║\n");
    printf("║  7. View Balances                                ║\n");
    printf("║  8. Transfer Tokens (Manual)                     ║\n");
    printf("║  9. View TX History (Account model only)         ║\n");
    printf("║  10. Switch Transaction Model                    ║\n");
    printf("║  11. Change Mining Difficulty                    ║\n");
    printf("║  12. Run Demo / Edge-Case Tests                  ║\n");
    printf("║  0. Exit                                         ║\n");
    printf("╚══════════════════════════════════════════════════╝\n");
    printf("Choice: ");
}

static void print_students(void) {
    printf("  Students:\n");
    for (int i = 0; i < student_count; i++)
        printf("    %s  %-20s  %s\n", registry[i].id, registry[i].name, registry[i].course);
}

static void do_mark_attendance(void) {
    char sid[16], status[16];
    print_students();
    printf("  Student ID: "); fflush(stdout);
    if (scanf("%15s", sid) != 1) return;
    printf("  Status (PRESENT/LATE/ABSENT): "); fflush(stdout);
    if (scanf("%15s", status) != 1) return;
    /* Uppercase */
    for (char *p = status; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
    mark_attendance(sid, status);
}

static void do_transfer(void) {
    char from[16], to[16];
    int  amount;
    print_students();
    printf("  From ID: "); scanf("%15s", from);
    printf("  To ID  : "); scanf("%15s", to);
    printf("  Amount : "); scanf("%d",   &amount);
    if (tx_model == MODEL_UTXO) {
        utxo_spend(from, to, amount);
    } else {
        Account *a = find_account(from);
        if (!a) { printf("  Account not found.\n"); return; }
        printf("  Nonce  : "); int nonce; scanf("%d", &nonce);
        account_transfer(from, to, amount, nonce);
    }
}

static void do_tx_history(void) {
    char sid[16];
    printf("  Student ID: "); scanf("%15s", sid);
    if (tx_model != MODEL_ACCOUNT) {
        printf("  (TX history is only available in Account model.)\n"); return;
    }
    print_tx_history(sid);
}

static void run_demo(void) {
    printf("\n=== AUTOMATED DEMO / EDGE CASE TESTS ===\n");

    printf("\n--- Test 1: Mark attendance (all statuses) ---\n");
    mark_attendance("S001", "PRESENT");   /* +10 */
    mark_attendance("S002", "LATE");      /* +5  */
    mark_attendance("S003", "ABSENT");    /* +0  - no tx */
    mark_attendance("S004", "PRESENT");   /* +10 */

    print_pending_pool();

    printf("\n--- Test 2: Solo mining ---\n");
    mine_solo();
    print_chain();
    print_balances();

    printf("\n--- Test 3: Pool mining ---\n");
    mark_attendance("S001", "PRESENT");
    mark_attendance("S005", "LATE");
    mine_pool();
    print_balances();

    printf("\n--- Test 4: Cloud mining (3 rounds) ---\n");
    mark_attendance("S002", "PRESENT");
    mine_cloud(3);

    printf("\n--- Test 5: Insufficient balance transfer ---\n");
    if (tx_model == MODEL_UTXO) {
        utxo_spend("S003", "S001", 999);   /* S003 has 0 balance */
    } else {
        account_transfer("S003", "S001", 999, 0);
    }

    printf("\n--- Test 6: Nonce mismatch (Account model) ---\n");
    if (tx_model == MODEL_ACCOUNT) {
        account_transfer("S001", "S002", 1, 999); /* wrong nonce */
    } else {
        printf("  (Switch to Account model to test nonce validation)\n");
    }

    printf("\n--- Test 7: Unprofitable cloud rental ---\n");
    mark_attendance("S001", "PRESENT");
    mine_cloud(1);  /* 1 round, reward < fees → unprofitable */

    printf("\n=== DEMO COMPLETE ===\n");
}

/* =========================================================
 * MAIN
 * ========================================================= */
int main(int argc, char *argv[]) {
    /* Parse args */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--difficulty") == 0 && i + 1 < argc) {
            int d = atoi(argv[++i]);
            if (d >= 1 && d <= 4) difficulty = d;
            else { fprintf(stderr, "Difficulty must be 1-4.\n"); return 1; }
        } else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "account") == 0) tx_model = MODEL_ACCOUNT;
            else tx_model = MODEL_UTXO;
        }
    }

    init_accounts();

    printf("Blockchain Attendance System F2 | Model: %s | Difficulty: %d\n",
           tx_model == MODEL_UTXO ? "UTXO" : "Account", difficulty);

    int choice;
    do {
        print_menu();
        if (scanf("%d", &choice) != 1) { choice = -1; while(getchar()!='\n'); }
        switch (choice) {
            case 1:  do_mark_attendance();  break;
            case 2:  print_pending_pool();  break;
            case 3:  mine_solo();           break;
            case 4:  mine_pool();           break;
            case 5: {
                int rounds;
                printf("  Number of rounds (1-5): "); scanf("%d", &rounds);
                mine_cloud(rounds);
                break;
            }
            case 6:  print_chain();         break;
            case 7:  print_balances();      break;
            case 8:  do_transfer();         break;
            case 9:  do_tx_history();       break;
            case 10:
                tx_model = (tx_model == MODEL_UTXO) ? MODEL_ACCOUNT : MODEL_UTXO;
                init_accounts();
                utxo_count = 0;
                printf("  Switched to %s model (balances reset).\n",
                       tx_model == MODEL_UTXO ? "UTXO" : "Account");
                break;
            case 11: {
                int d; printf("  New difficulty (1-4): "); scanf("%d", &d);
                if (d >= 1 && d <= 4) { difficulty = d; printf("  Difficulty set to %d.\n", d); }
                else printf("  Invalid.\n");
                break;
            }
            case 12: run_demo(); break;
            case 0:  printf("  Goodbye.\n"); break;
            default: printf("  Invalid choice.\n");
        }
    } while (choice != 0);

    /* Cleanup linked lists */
    for (int i = 0; i < student_count; i++) {
        TxHistoryNode *n = accounts[i].history;
        while (n) { TxHistoryNode *tmp = n->next; free(n); n = tmp; }
    }
    Block *b = chain_head;
    while (b) { Block *tmp = b->next; free(b); b = tmp; }
    return 0;
}