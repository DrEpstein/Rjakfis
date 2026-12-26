#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define RJAKFIS_MAGIC "RJAKFIS1"
#define RJAKFIS_TRAILER_SIZE 24
#define RJAKFIS_HANDPRINT INT64_C(0x524A4B46)
#define RJAKFIS_VERSION 100
#define RJAKFIS_FLAG_SANDBOX UINT64_C(1)

#define PAGE_SIZE 64
#define MAX_K_DEPTH 64
#define MAX_SPACE_IO_BYTES (64 * 1024 * 1024)
#define MAX_STEPS_GUARD_COMMENT 10000000

static void die_msg(const char *msg) {
    fprintf(stderr, "rjakfis: %s\n", msg);
    exit(2);
}

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) die_msg("out of memory");
    return p;
}

static void *xcalloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) die_msg("out of memory");
    return p;
}

static void *xrealloc(void *p, size_t n) {
    void *np = realloc(p, n ? n : 1);
    if (!np) die_msg("out of memory");
    return np;
}

static uint64_t rng_state = UINT64_C(0x9E3779B97F4A7C15);

static void rng_seed(void) {
    uint64_t t = (uint64_t)time(NULL);
    uint64_t p = (uint64_t)getpid();
    struct timespec ts;
    uint64_t ns = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        ns = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 20);
    }
    rng_state ^= (t << 17) ^ (p * UINT64_C(0xD6E8FEB86659FD93)) ^ ns;
    if (rng_state == 0) rng_state = UINT64_C(0xA5A5A5A5A5A5A5A5);
}

static uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * UINT64_C(0x2545F4914F6CDD1D);
}

static uint64_t read_le64(const unsigned char *b) {
    return ((uint64_t)b[0]) |
           ((uint64_t)b[1] << 8) |
           ((uint64_t)b[2] << 16) |
           ((uint64_t)b[3] << 24) |
           ((uint64_t)b[4] << 32) |
           ((uint64_t)b[5] << 40) |
           ((uint64_t)b[6] << 48) |
           ((uint64_t)b[7] << 56);
}

static void write_le64(unsigned char *b, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        b[i] = (unsigned char)((v >> (i * 8)) & 0xFF);
    }
}

static unsigned char *read_file_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;

    struct stat st;
    if (fstat(fileno(fp), &st) == 0 && S_ISDIR(st.st_mode)) {
        fclose(fp);
        errno = EISDIR;
        return NULL;
    }

    size_t cap = 4096, len = 0;
    unsigned char *buf = (unsigned char *)xmalloc(cap + 1);
    for (;;) {
        if (len == cap) {
            if (cap >= (size_t)MAX_SPACE_IO_BYTES) {
                free(buf);
                fclose(fp);
                errno = EFBIG;
                return NULL;
            }
            size_t ncap = cap <= (size_t)MAX_SPACE_IO_BYTES / 2
                          ? cap * 2
                          : (size_t)MAX_SPACE_IO_BYTES;
            buf = (unsigned char *)xrealloc(buf, ncap + 1);
            cap = ncap;
        }
        size_t n = fread(buf + len, 1, cap - len, fp);
        len += n;
        if (n == 0) {
            if (ferror(fp)) {
                free(buf);
                fclose(fp);
                return NULL;
            }
            break;
        }
    }
    fclose(fp);
    buf[len] = '\0';
    *out_len = len;
    return buf;
}

static int read_exact(int fd, unsigned char *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_exact(int fd, const unsigned char *buf, size_t n) {
    size_t put = 0;
    while (put < n) {
        ssize_t w = write(fd, buf + put, n - put);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        put += (size_t)w;
    }
    return 0;
}

static int64_t safe_div(int64_t a, int64_t b) {
    if (b == 0) return 0;
    if (b == -1) return (int64_t)(0 - (uint64_t)a);
    return a / b;
}

static int64_t safe_mod(int64_t a, int64_t b) {
    return (b == 0 || b == -1) ? 0 : a % b;
}

static int64_t floor_div_i64(int64_t a, int64_t b) {
    int64_t q = a / b;
    int64_t r = a % b;
    if (r < 0) q--;
    return q;
}

static int64_t ceil_div_i64(int64_t a, int64_t b) {
    int64_t q = a / b;
    int64_t r = a % b;
    if (r > 0) q++;
    return q;
}

typedef struct {
    int64_t px, py;
    uint32_t non_space;
    uint8_t used;
    int64_t cells[PAGE_SIZE * PAGE_SIZE];
} SpacePage;

typedef struct {
    SpacePage *buckets;
    size_t cap;
    size_t count;
    int has_bounds;
    int bounds_dirty;
    int64_t min_x, max_x, min_y, max_y;
} Space;

static inline int64_t page_coord(int64_t v) {
    return (v >= 0) ? (v / PAGE_SIZE) : ((v + 1) / PAGE_SIZE - 1);
}

static inline int page_local(int64_t v) {
    int r = (int)(v % PAGE_SIZE);
    return r < 0 ? r + PAGE_SIZE : r;
}

static uint64_t hash_page(int64_t px, int64_t py) {
    uint64_t h = (uint64_t)px * UINT64_C(0x9E3779B97F4A7C15) ^
                 ((uint64_t)py * UINT64_C(0xBF58476D1CE4E5B9));
    h ^= h >> 30;
    h *= UINT64_C(0x94D049BB133111EB);
    h ^= h >> 31;
    return h;
}

static void space_init(Space *s) {
    memset(s, 0, sizeof(*s));
    s->cap = 64;
    s->buckets = (SpacePage *)xcalloc(s->cap, sizeof(SpacePage));
}

static void space_free(Space *s) {
    free(s->buckets);
    memset(s, 0, sizeof(*s));
}

static void space_rehash(Space *s, size_t new_cap) {
    SpacePage *nb = (SpacePage *)xcalloc(new_cap, sizeof(SpacePage));
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->buckets[i].used) continue;
        size_t idx = (size_t)(hash_page(s->buckets[i].px, s->buckets[i].py) & mask);
        while (nb[idx].used) idx = (idx + 1) & mask;
        nb[idx] = s->buckets[i];
    }
    free(s->buckets);
    s->buckets = nb;
    s->cap = new_cap;
}

static SpacePage *space_find_page(const Space *s, int64_t px, int64_t py) {
    size_t mask = s->cap - 1;
    size_t idx = (size_t)(hash_page(px, py) & mask);
    for (;;) {
        SpacePage *p = &s->buckets[idx];
        if (!p->used) return NULL;
        if (p->px == px && p->py == py) return p;
        idx = (idx + 1) & mask;
    }
}

static SpacePage *space_get_or_create_page(Space *s, int64_t px, int64_t py) {
    if ((s->count + 1) * 10 >= s->cap * 7) {
        space_rehash(s, s->cap * 2);
    }
    size_t mask = s->cap - 1;
    size_t idx = (size_t)(hash_page(px, py) & mask);
    for (;;) {
        SpacePage *p = &s->buckets[idx];
        if (!p->used) {
            p->px = px;
            p->py = py;
            p->non_space = 0;
            p->used = 1;
            for (int i = 0; i < PAGE_SIZE * PAGE_SIZE; i++) p->cells[i] = 32;
            s->count++;
            return p;
        }
        if (p->px == px && p->py == py) return p;
        idx = (idx + 1) & mask;
    }
}

static inline int64_t space_get(const Space *s, int64_t x, int64_t y) {
    int64_t px = page_coord(x), py = page_coord(y);
    SpacePage *p = space_find_page(s, px, py);
    if (!p) return 32;
    return p->cells[page_local(y) * PAGE_SIZE + page_local(x)];
}

static void space_put(Space *s, int64_t x, int64_t y, int64_t val) {
    int64_t px = page_coord(x), py = page_coord(y);
    if (val == 32) {
        SpacePage *p = space_find_page(s, px, py);
        if (!p) return;
        int off = page_local(y) * PAGE_SIZE + page_local(x);
        if (p->cells[off] != 32) {
            p->cells[off] = 32;
            p->non_space--;
            if (s->has_bounds &&
                (x == s->min_x || x == s->max_x || y == s->min_y || y == s->max_y)) {
                s->bounds_dirty = 1;
            }
        }
        return;
    }
    SpacePage *p = space_get_or_create_page(s, px, py);
    int off = page_local(y) * PAGE_SIZE + page_local(x);
    if (p->cells[off] == 32) p->non_space++;
    p->cells[off] = val;
    if (!s->has_bounds) {
        s->has_bounds = 1;
        s->bounds_dirty = 0;
        s->min_x = s->max_x = x;
        s->min_y = s->max_y = y;
    } else {
        if (x < s->min_x) s->min_x = x;
        if (x > s->max_x) s->max_x = x;
        if (y < s->min_y) s->min_y = y;
        if (y > s->max_y) s->max_y = y;
    }
}

static void space_update_bounds(Space *s) {
    if (!s->bounds_dirty) return;
    int found = 0;
    int64_t mnx = 0, mxx = 0, mny = 0, mxy = 0;
    for (size_t i = 0; i < s->cap; i++) {
        SpacePage *p = &s->buckets[i];
        if (!p->used || p->non_space == 0) continue;
        int64_t bx = p->px * PAGE_SIZE;
        int64_t by = p->py * PAGE_SIZE;
        for (int ly = 0; ly < PAGE_SIZE; ly++) {
            for (int lx = 0; lx < PAGE_SIZE; lx++) {
                if (p->cells[ly * PAGE_SIZE + lx] != 32) {
                    int64_t x = bx + lx;
                    int64_t y = by + ly;
                    if (!found) {
                        mnx = mxx = x;
                        mny = mxy = y;
                        found = 1;
                    } else {
                        if (x < mnx) mnx = x;
                        if (x > mxx) mxx = x;
                        if (y < mny) mny = y;
                        if (y > mxy) mxy = y;
                    }
                }
            }
        }
    }
    s->has_bounds = found;
    s->bounds_dirty = 0;
    s->min_x = mnx; s->max_x = mxx;
    s->min_y = mny; s->max_y = mxy;
}

static void space_load_program(Space *s, const unsigned char *data, size_t len) {
    int64_t x = 0, y = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char b = data[i];
        if (b == '\n') {
            y++;
            x = 0;
        } else if (b == '\r') {
        } else if (b == '\f') {
        } else {
            space_put(s, x++, y, (int64_t)b);
        }
    }
}

typedef struct {
    int64_t *data;
    size_t sp;
    size_t cap;
} Stack;

static void stack_init(Stack *st) {
    st->data = NULL;
    st->sp = 0;
    st->cap = 0;
}

static void stack_free(Stack *st) {
    free(st->data);
    st->data = NULL;
    st->sp = 0;
    st->cap = 0;
}

static void stack_clone(Stack *dst, const Stack *src) {
    dst->sp = src->sp;
    dst->cap = src->sp;
    if (src->sp > 0) {
        dst->data = (int64_t *)xmalloc(src->sp * sizeof(int64_t));
        memcpy(dst->data, src->data, src->sp * sizeof(int64_t));
    } else {
        dst->data = NULL;
    }
}

static inline void stack_push(Stack *st, int64_t v) {
    if (st->sp == st->cap) {
        size_t ncap = st->cap ? st->cap * 2 : 32;
        st->data = (int64_t *)xrealloc(st->data, ncap * sizeof(int64_t));
        st->cap = ncap;
    }
    st->data[st->sp++] = v;
}

static inline int64_t stack_pop(Stack *st) {
    return st->sp > 0 ? st->data[--st->sp] : 0;
}

typedef struct VM VM;
typedef struct IP IP;
typedef void (*FpFn)(VM *vm, IP *ip);

typedef struct {
    uint32_t id;
    FpFn fn;
} FpEntry;

typedef struct {
    FpEntry *data;
    size_t sp;
    size_t cap;
} FpStack;

static void fp_stack_push(FpStack *fs, uint32_t id, FpFn fn) {
    if (fs->sp == fs->cap) {
        size_t ncap = fs->cap ? fs->cap * 2 : 4;
        fs->data = (FpEntry *)xrealloc(fs->data, ncap * sizeof(FpEntry));
        fs->cap = ncap;
    }
    fs->data[fs->sp].id = id;
    fs->data[fs->sp].fn = fn;
    fs->sp++;
}

static void fp_stack_unload(FpStack *fs, uint32_t id) {
    for (size_t i = fs->sp; i > 0; i--) {
        if (fs->data[i - 1].id == id) {
            for (size_t j = i - 1; j + 1 < fs->sp; j++) {
                fs->data[j] = fs->data[j + 1];
            }
            fs->sp--;
            return;
        }
    }
}

static void fp_stack_clone(FpStack *dst, const FpStack *src) {
    dst->sp = src->sp;
    dst->cap = src->sp;
    if (src->sp > 0) {
        dst->data = (FpEntry *)xmalloc(src->sp * sizeof(FpEntry));
        memcpy(dst->data, src->data, src->sp * sizeof(FpEntry));
    } else {
        dst->data = NULL;
    }
}

struct IP {
    int64_t id;
    int64_t x, y;
    int64_t dx, dy;
    int64_t ox, oy;
    int string_mode;
    int last_was_space;
    Stack *stacks;
    size_t stack_count;
    size_t stack_cap;
    FpStack fps[26];
};

typedef struct {
    int64_t x, y;
} RefCell;

struct VM {
    Space space;
    IP *ips;
    size_t ip_count;
    size_t ip_cap;
    int64_t next_ip_id;
    int halted;
    int exit_code;
    int sandbox;
    int argc;
    char **argv;
    int64_t hrti_marks;
    struct timespec *hrti_tbl;
    int64_t *hrti_ids;
    size_t hrti_cnt, hrti_cap;
    RefCell *refs;
    size_t ref_cnt, ref_cap;
};

static inline Stack *ip_toss(IP *ip) {
    return &ip->stacks[ip->stack_count - 1];
}

static inline Stack *ip_soss(IP *ip) {
    return &ip->stacks[ip->stack_count - 2];
}

static inline int64_t ip_pop(IP *ip) {
    return stack_pop(ip_toss(ip));
}

static inline void ip_push(IP *ip, int64_t v) {
    stack_push(ip_toss(ip), v);
}

static inline void ip_reflect(IP *ip) {
    ip->dx = -ip->dx;
    ip->dy = -ip->dy;
}

static void ip_init(IP *ip, int64_t id) {
    memset(ip, 0, sizeof(*ip));
    ip->id = id;
    ip->dx = 1;
    ip->dy = 0;
    ip->stack_cap = 4;
    ip->stack_count = 1;
    ip->stacks = (Stack *)xcalloc(ip->stack_cap, sizeof(Stack));
    stack_init(&ip->stacks[0]);
}

static void ip_free(IP *ip) {
    for (size_t i = 0; i < ip->stack_count; i++) stack_free(&ip->stacks[i]);
    free(ip->stacks);
    for (int i = 0; i < 26; i++) free(ip->fps[i].data);
    memset(ip, 0, sizeof(*ip));
}

static void ip_clone(IP *dst, const IP *src, int64_t new_id) {
    memset(dst, 0, sizeof(*dst));
    dst->id = new_id;
    dst->x = src->x; dst->y = src->y;
    dst->dx = src->dx; dst->dy = src->dy;
    dst->ox = src->ox; dst->oy = src->oy;
    dst->string_mode = src->string_mode;
    dst->last_was_space = src->last_was_space;
    dst->stack_count = src->stack_count;
    dst->stack_cap = src->stack_count;
    dst->stacks = (Stack *)xcalloc(dst->stack_cap, sizeof(Stack));
    for (size_t i = 0; i < src->stack_count; i++) {
        stack_clone(&dst->stacks[i], &src->stacks[i]);
    }
    for (int i = 0; i < 26; i++) {
        fp_stack_clone(&dst->fps[i], &src->fps[i]);
    }
}

static char *ip_pop_gnirts(IP *ip) {
    size_t cap = 256, len = 0;
    char *s = (char *)xmalloc(cap);
    for (;;) {
        int64_t c = ip_pop(ip);
        if (c == 0) break;
        if (len + 1 >= cap) {
            cap *= 2;
            s = (char *)xrealloc(s, cap);
        }
        s[len++] = (char)(c & 0xFF);
    }
    s[len] = '\0';
    return s;
}

#define FP_ID(a,b,c,d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | \
                        ((uint32_t)(c) << 8)  | ((uint32_t)(d)))

static void fp_null_op(VM *vm, IP *ip) { (void)vm; ip_reflect(ip); }

static void fp_roma_C(VM *vm, IP *ip) { (void)vm; ip_push(ip, 100); }
static void fp_roma_D(VM *vm, IP *ip) { (void)vm; ip_push(ip, 500); }
static void fp_roma_I(VM *vm, IP *ip) { (void)vm; ip_push(ip, 1); }
static void fp_roma_L(VM *vm, IP *ip) { (void)vm; ip_push(ip, 50); }
static void fp_roma_M(VM *vm, IP *ip) { (void)vm; ip_push(ip, 1000); }
static void fp_roma_V(VM *vm, IP *ip) { (void)vm; ip_push(ip, 5); }
static void fp_roma_X(VM *vm, IP *ip) { (void)vm; ip_push(ip, 10); }

static void fp_modu_M(VM *vm, IP *ip) {
    (void)vm;
    int64_t b = ip_pop(ip), a = ip_pop(ip);
    if (b == 0) { ip_push(ip, 0); return; }
    int64_t r = safe_mod(a, b);
    if (r != 0 && ((r < 0) != (b < 0))) r += b;
    ip_push(ip, r);
}
static void fp_modu_R(VM *vm, IP *ip) {
    (void)vm;
    int64_t b = ip_pop(ip), a = ip_pop(ip);
    ip_push(ip, safe_mod(a, b));
}
static void fp_modu_U(VM *vm, IP *ip) {
    (void)vm;
    int64_t b = ip_pop(ip), a = ip_pop(ip);
    if (b == 0) { ip_push(ip, 0); return; }
    int64_t r = safe_mod(a, b);
    if (r < 0) r = -r;
    ip_push(ip, r);
}

static void fp_bool_A(VM *vm, IP *ip) {
    (void)vm;
    int64_t b = ip_pop(ip), a = ip_pop(ip);
    ip_push(ip, a & b);
}
static void fp_bool_N(VM *vm, IP *ip) {
    (void)vm;
    ip_push(ip, ~ip_pop(ip));
}
static void fp_bool_O(VM *vm, IP *ip) {
    (void)vm;
    int64_t b = ip_pop(ip), a = ip_pop(ip);
    ip_push(ip, a | b);
}
static void fp_bool_X(VM *vm, IP *ip) {
    (void)vm;
    int64_t b = ip_pop(ip), a = ip_pop(ip);
    ip_push(ip, a ^ b);
}

static void fp_refc_R(VM *vm, IP *ip) {
    int64_t y = ip_pop(ip), x = ip_pop(ip);
    if (vm->ref_cnt == vm->ref_cap) {
        size_t ncap = vm->ref_cap ? vm->ref_cap * 2 : 16;
        vm->refs = (RefCell *)xrealloc(vm->refs, ncap * sizeof(RefCell));
        vm->ref_cap = ncap;
    }
    int64_t id = (int64_t)vm->ref_cnt + 1;
    vm->refs[vm->ref_cnt].x = x;
    vm->refs[vm->ref_cnt].y = y;
    vm->ref_cnt++;
    ip_push(ip, id);
}
static void fp_refc_D(VM *vm, IP *ip) {
    int64_t id = ip_pop(ip);
    if (id <= 0 || (size_t)id > vm->ref_cnt) {
        ip_reflect(ip);
        return;
    }
    ip_push(ip, vm->refs[id - 1].x);
    ip_push(ip, vm->refs[id - 1].y);
}

static ssize_t hrti_find(const VM *vm, int64_t ip_id) {
    for (size_t i = 0; i < vm->hrti_cnt; i++) {
        if (vm->hrti_ids[i] == ip_id) return (ssize_t)i;
    }
    return -1;
}
static void fp_hrti_G(VM *vm, IP *ip) { (void)vm; ip_push(ip, 1);  }
static void fp_hrti_M(VM *vm, IP *ip) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) { ip_reflect(ip); return; }
    ssize_t idx = hrti_find(vm, ip->id);
    if (idx < 0) {
        if (vm->hrti_cnt == vm->hrti_cap) {
            size_t ncap = vm->hrti_cap ? vm->hrti_cap * 2 : 8;
            vm->hrti_tbl = (struct timespec *)xrealloc(vm->hrti_tbl, ncap * sizeof(struct timespec));
            vm->hrti_ids = (int64_t *)xrealloc(vm->hrti_ids, ncap * sizeof(int64_t));
            vm->hrti_cap = ncap;
        }
        idx = (ssize_t)vm->hrti_cnt++;
        vm->hrti_ids[idx] = ip->id;
    }
    vm->hrti_tbl[idx] = now;
}
static void fp_hrti_T(VM *vm, IP *ip) {
    ssize_t idx = hrti_find(vm, ip->id);
    if (idx < 0) { ip_reflect(ip); return; }
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) { ip_reflect(ip); return; }
    int64_t us = (int64_t)(now.tv_sec - vm->hrti_tbl[idx].tv_sec) * 1000000 +
                 (int64_t)(now.tv_nsec - vm->hrti_tbl[idx].tv_nsec) / 1000;
    ip_push(ip, us);
}
static void fp_hrti_E(VM *vm, IP *ip) {
    ssize_t idx = hrti_find(vm, ip->id);
    if (idx >= 0) {
        for (size_t j = (size_t)idx; j + 1 < vm->hrti_cnt; j++) {
            vm->hrti_ids[j] = vm->hrti_ids[j + 1];
            vm->hrti_tbl[j] = vm->hrti_tbl[j + 1];
        }
        vm->hrti_cnt--;
    }
}
static void fp_hrti_S(VM *vm, IP *ip) {
    (void)vm;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) { ip_reflect(ip); return; }
    ip_push(ip, (int64_t)(now.tv_nsec / 1000));
}

typedef struct { char ch; FpFn fn; } FpBind;
typedef struct { uint32_t id; const FpBind *binds; size_t nbinds; } FpDef;

static const FpBind fp_null_binds[] = {
    {'A', fp_null_op}, {'B', fp_null_op}, {'C', fp_null_op}, {'D', fp_null_op},
    {'E', fp_null_op}, {'F', fp_null_op}, {'G', fp_null_op}, {'H', fp_null_op},
    {'I', fp_null_op}, {'J', fp_null_op}, {'K', fp_null_op}, {'L', fp_null_op},
    {'M', fp_null_op}, {'N', fp_null_op}, {'O', fp_null_op}, {'P', fp_null_op},
    {'Q', fp_null_op}, {'R', fp_null_op}, {'S', fp_null_op}, {'T', fp_null_op},
    {'U', fp_null_op}, {'V', fp_null_op}, {'W', fp_null_op}, {'X', fp_null_op},
    {'Y', fp_null_op}, {'Z', fp_null_op},
};
static const FpBind fp_roma_binds[] = {
    {'C', fp_roma_C}, {'D', fp_roma_D}, {'I', fp_roma_I},
    {'L', fp_roma_L}, {'M', fp_roma_M}, {'V', fp_roma_V}, {'X', fp_roma_X},
};
static const FpBind fp_modu_binds[] = {
    {'M', fp_modu_M}, {'R', fp_modu_R}, {'U', fp_modu_U},
};
static const FpBind fp_bool_binds[] = {
    {'A', fp_bool_A}, {'N', fp_bool_N}, {'O', fp_bool_O}, {'X', fp_bool_X},
};
static const FpBind fp_refc_binds[] = {
    {'D', fp_refc_D}, {'R', fp_refc_R},
};
static const FpBind fp_hrti_binds[] = {
    {'E', fp_hrti_E}, {'G', fp_hrti_G}, {'M', fp_hrti_M},
    {'S', fp_hrti_S}, {'T', fp_hrti_T},
};

static const FpDef fp_defs[] = {
    {FP_ID('N','U','L','L'), fp_null_binds, sizeof(fp_null_binds)/sizeof(fp_null_binds[0])},
    {FP_ID('R','O','M','A'), fp_roma_binds, sizeof(fp_roma_binds)/sizeof(fp_roma_binds[0])},
    {FP_ID('M','O','D','U'), fp_modu_binds, sizeof(fp_modu_binds)/sizeof(fp_modu_binds[0])},
    {FP_ID('B','O','O','L'), fp_bool_binds, sizeof(fp_bool_binds)/sizeof(fp_bool_binds[0])},
    {FP_ID('R','E','F','C'), fp_refc_binds, sizeof(fp_refc_binds)/sizeof(fp_refc_binds[0])},
    {FP_ID('H','R','T','I'), fp_hrti_binds, sizeof(fp_hrti_binds)/sizeof(fp_hrti_binds[0])},
};

static const FpDef *fp_lookup(uint32_t id) {
    for (size_t i = 0; i < sizeof(fp_defs)/sizeof(fp_defs[0]); i++) {
        if (fp_defs[i].id == id) return &fp_defs[i];
    }
    return NULL;
}

static void ip_wrap_if_outside(Space *s, IP *ip) {
    if (!s->has_bounds) return;
    if (s->bounds_dirty) space_update_bounds(s);
    if (!s->has_bounds) return;
    if (ip->x >= s->min_x && ip->x <= s->max_x &&
        ip->y >= s->min_y && ip->y <= s->max_y) {
        return;
    }
    if (ip->dx == 0 && ip->dy == 0) return;

    int have_range = 0;
    int64_t k_lo = 0, k_hi = 0;

    if (ip->dx > 0) {
        int64_t lo = ceil_div_i64(ip->x - s->max_x, ip->dx);
        int64_t hi = floor_div_i64(ip->x - s->min_x, ip->dx);
        k_lo = lo; k_hi = hi; have_range = 1;
    } else if (ip->dx < 0) {
        int64_t adx = -ip->dx;
        int64_t lo = ceil_div_i64(s->min_x - ip->x, adx);
        int64_t hi = floor_div_i64(s->max_x - ip->x, adx);
        k_lo = lo; k_hi = hi; have_range = 1;
    } else if (ip->x < s->min_x || ip->x > s->max_x) {
        int64_t w = s->max_x - s->min_x + 1;
        int64_t r = (ip->x - s->min_x) % w;
        if (r < 0) r += w;
        ip->x = s->min_x + r;
    }

    if (ip->dy > 0) {
        int64_t lo = ceil_div_i64(ip->y - s->max_y, ip->dy);
        int64_t hi = floor_div_i64(ip->y - s->min_y, ip->dy);
        if (!have_range) { k_lo = lo; k_hi = hi; have_range = 1; }
        else { if (lo > k_lo) k_lo = lo; if (hi < k_hi) k_hi = hi; }
    } else if (ip->dy < 0) {
        int64_t ady = -ip->dy;
        int64_t lo = ceil_div_i64(s->min_y - ip->y, ady);
        int64_t hi = floor_div_i64(s->max_y - ip->y, ady);
        if (!have_range) { k_lo = lo; k_hi = hi; have_range = 1; }
        else { if (lo > k_lo) k_lo = lo; if (hi < k_hi) k_hi = hi; }
    } else if (ip->y < s->min_y || ip->y > s->max_y) {
        int64_t h = s->max_y - s->min_y + 1;
        int64_t r = (ip->y - s->min_y) % h;
        if (r < 0) r += h;
        ip->y = s->min_y + r;
    }

    if (have_range && k_hi >= k_lo) {
        ip->x -= k_hi * ip->dx;
        ip->y -= k_hi * ip->dy;
    } else if (have_range) {
        int64_t w = s->max_x - s->min_x + 1;
        int64_t h = s->max_y - s->min_y + 1;
        int64_t rx = (ip->x - s->min_x) % w; if (rx < 0) rx += w;
        int64_t ry = (ip->y - s->min_y) % h; if (ry < 0) ry += h;
        ip->x = s->min_x + rx;
        ip->y = s->min_y + ry;
    }
}

static void ip_step_raw(Space *s, IP *ip) {
    ip->x += ip->dx;
    ip->y += ip->dy;
    ip_wrap_if_outside(s, ip);
}

static void ip_jump_n(Space *s, IP *ip, int64_t n) {
    if (n == 0) return;
    if (!s->has_bounds) {
        ip->x += n * ip->dx;
        ip->y += n * ip->dy;
        return;
    }
    if (s->bounds_dirty) space_update_bounds(s);
    if (!s->has_bounds) return;

    int64_t d = n;
    int64_t dx = ip->dx, dy = ip->dy;

    if (dx != 0 && dy == 0) {
        int64_t w = s->max_x - s->min_x + 1;
        int64_t abs_dx = dx > 0 ? dx : -dx;
        int64_t step_mod = (d % w);
        ip->x += step_mod * dx;
        if (abs_dx == 1 && (ip->x < s->min_x || ip->x > s->max_x)) {
            int64_t rx = (ip->x - s->min_x) % w;
            if (rx < 0) rx += w;
            ip->x = s->min_x + rx;
            return;
        }
        ip_wrap_if_outside(s, ip);
        return;
    }
    if (dy != 0 && dx == 0) {
        int64_t h = s->max_y - s->min_y + 1;
        int64_t abs_dy = dy > 0 ? dy : -dy;
        int64_t step_mod = (d % h);
        ip->y += step_mod * dy;
        if (abs_dy == 1 && (ip->y < s->min_y || ip->y > s->max_y)) {
            int64_t ry = (ip->y - s->min_y) % h;
            if (ry < 0) ry += h;
            ip->y = s->min_y + ry;
            return;
        }
        ip_wrap_if_outside(s, ip);
        return;
    }
    ip->x += d * dx;
    ip->y += d * dy;
    ip_wrap_if_outside(s, ip);
}

static int ip_skip_ws_and_comments(Space *s, IP *ip) {
    if (ip->string_mode) return 0;
    int64_t start_x = ip->x, start_y = ip->y;
    int64_t guard = 0;
    for (;;) {
        int64_t c = space_get(s, ip->x, ip->y);
        if (c == 32) {
            ip_step_raw(s, ip);
            if (ip->x == start_x && ip->y == start_y) {
                fprintf(stderr, "rjakfis: infinite whitespace/comment loop at (%lld, %lld)\n",
                        (long long)start_x, (long long)start_y);
                return -1;
            }
        } else if (c == ';') {
            int64_t cx = ip->x, cy = ip->y;
            for (;;) {
                ip_step_raw(s, ip);
                if (ip->x == cx && ip->y == cy) {
                    fprintf(stderr, "rjakfis: unclosed ';' comment at (%lld, %lld)\n",
                            (long long)cx, (long long)cy);
                    return -1;
                }
                if (space_get(s, ip->x, ip->y) == ';') {
                    ip_step_raw(s, ip);
                    break;
                }
                if (++guard > MAX_STEPS_GUARD_COMMENT) {
                    fprintf(stderr, "rjakfis: unclosed ';' comment at (%lld, %lld)\n",
                            (long long)cx, (long long)cy);
                    return -1;
                }
            }
            if (ip->x == start_x && ip->y == start_y) {
                fprintf(stderr, "rjakfis: infinite whitespace/comment loop at (%lld, %lld)\n",
                        (long long)start_x, (long long)start_y);
                return -1;
            }
        } else {
            return 0;
        }
        if (++guard > MAX_STEPS_GUARD_COMMENT) {
            fprintf(stderr, "rjakfis: infinite whitespace/comment loop at (%lld, %lld)\n",
                    (long long)start_x, (long long)start_y);
            return -1;
        }
    }
}

static int run_shell(const char *cmd) {
    fflush(stdout);
    fflush(stderr);
    if (cmd[0] == '\0') return 0;
    int st = system(cmd);
    if (st == -1) return -1;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return 1;
}

static int read_int_stdin(int64_t *out) {
    fflush(stdout);
    int ch;
    int neg = 0;
    for (;;) {
        ch = getchar();
        if (ch == EOF) return 0;
        if (ch == '-') {
            int nxt = getchar();
            if (nxt != EOF && isdigit((unsigned char)nxt)) {
                neg = 1;
                ch = nxt;
                break;
            }
            if (nxt != EOF) ungetc(nxt, stdin);
            continue;
        }
        if (isdigit((unsigned char)ch)) break;
    }
    uint64_t val = (uint64_t)(ch - '0');
    for (;;) {
        ch = getchar();
        if (ch == EOF) break;
        if (!isdigit((unsigned char)ch)) {
            ungetc(ch, stdin);
            break;
        }
        val = val * 10 + (uint64_t)(ch - '0');
    }
    *out = neg ? -(int64_t)val : (int64_t)val;
    return 1;
}

static int write_file_rect(const Space *s, const char *fname,
                           int64_t vx, int64_t vy,
                           int64_t sx, int64_t sy, int64_t flags) {
    if (sx < 0 || sy < 0) return -1;
    FILE *fp = fopen(fname, "wb");
    if (!fp) return -1;

    int err = 0;
    if (flags & 1) {
        size_t cap = 4096, len = 0, last_nonempty_end = 0;
        char *out = (char *)xmalloc(cap);
        for (int64_t r = 0; r < sy; r++) {
            size_t row_start = len;
            size_t row_len = (size_t)sx;
            if (len > SIZE_MAX - 2 || row_len > SIZE_MAX - 2 - len) {
                free(out);
                fclose(fp);
                return -1;
            }
            if (len + row_len + 2 > cap) {
                size_t need = len + row_len + 2;
                size_t ncap = need <= SIZE_MAX / 2 ? need * 2 : need;
                out = (char *)xrealloc(out, ncap);
                cap = ncap;
            }
            for (int64_t col = 0; col < sx; col++) {
                out[len++] = (char)(space_get(s, vx + col, vy + r) & 0xFF);
            }
            while (len > row_start && out[len - 1] == ' ') len--;
            if (len > row_start) {
                out[len++] = '\n';
                last_nonempty_end = len;
            } else {
                out[len++] = '\n';
            }
        }
        if (last_nonempty_end > 0 &&
            fwrite(out, 1, last_nonempty_end, fp) != last_nonempty_end) {
            err = -1;
        }
        free(out);
    } else {
        size_t row_cap = sx > 0 ? (size_t)sx : 1;
        char *row = (char *)xmalloc(row_cap);
        for (int64_t r = 0; r < sy; r++) {
            for (int64_t col = 0; col < sx; col++) {
                row[col] = (char)(space_get(s, vx + col, vy + r) & 0xFF);
            }
            if (sx > 0 && fwrite(row, 1, (size_t)sx, fp) != (size_t)sx) {
                err = -1;
                break;
            }
            if (r + 1 < sy && fputc('\n', fp) == EOF) {
                err = -1;
                break;
            }
        }
        free(row);
    }
    if (fclose(fp) != 0) err = -1;
    return err;
}

typedef struct {
    int64_t *data;
    size_t len;
    size_t cap;
} I64Vec;

static void vec_push(I64Vec *v, int64_t x) {
    if (v->len == v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 64;
        v->data = (int64_t *)xrealloc(v->data, ncap * sizeof(int64_t));
        v->cap = ncap;
    }
    v->data[v->len++] = x;
}

static void vec_push_cstr_forward(I64Vec *v, const char *s) {
    for (size_t i = 0; s[i] != '\0'; i++) {
        vec_push(v, (unsigned char)s[i]);
    }
    vec_push(v, 0);
}

static void exec_sysinfo(VM *vm, IP *ip) {
    int64_t arg = ip_pop(ip);
    I64Vec v = {NULL, 0, 0};

    if (vm->space.bounds_dirty) space_update_bounds(&vm->space);

    int64_t flags = 0x01 | 0x10;
    if (!vm->sandbox) flags |= (0x02 | 0x04 | 0x08);
    vec_push(&v, flags);

    vec_push(&v, (int64_t)sizeof(int64_t));

    vec_push(&v, RJAKFIS_HANDPRINT);

    vec_push(&v, RJAKFIS_VERSION);

    vec_push(&v, 1);

    vec_push(&v, '/');

    vec_push(&v, 2);

    vec_push(&v, ip->id);

    vec_push(&v, 0);

    vec_push(&v, ip->x);
    vec_push(&v, ip->y);

    vec_push(&v, ip->dx);
    vec_push(&v, ip->dy);

    vec_push(&v, ip->ox);
    vec_push(&v, ip->oy);

    int64_t mnx = vm->space.has_bounds ? vm->space.min_x : 0;
    int64_t mny = vm->space.has_bounds ? vm->space.min_y : 0;
    int64_t szx = vm->space.has_bounds ? (vm->space.max_x - vm->space.min_x) : 0;
    int64_t szy = vm->space.has_bounds ? (vm->space.max_y - vm->space.min_y) : 0;
    vec_push(&v, mnx);
    vec_push(&v, mny);

    vec_push(&v, szx);
    vec_push(&v, szy);

    time_t now = time(NULL);
    struct tm *tm = localtime(&now);
    int64_t dval = tm ? (((int64_t)tm->tm_year << 16) |
                         ((int64_t)(tm->tm_mon + 1) << 8) |
                         (int64_t)tm->tm_mday) : 0;
    int64_t tval = tm ? (((int64_t)tm->tm_hour << 16) |
                         ((int64_t)tm->tm_min << 8) |
                         (int64_t)tm->tm_sec) : 0;
    vec_push(&v, dval);

    vec_push(&v, tval);

    vec_push(&v, (int64_t)ip->stack_count);

    for (size_t i = ip->stack_count; i > 0; i--) {
        vec_push(&v, (int64_t)ip->stacks[i - 1].sp);
    }

    for (int i = 0; i < vm->argc; i++) {
        vec_push_cstr_forward(&v, vm->argv[i]);
    }
    vec_push(&v, 0);

    if (environ) {
        for (size_t i = 0; environ[i] != NULL; i++) {
            vec_push_cstr_forward(&v, environ[i]);
        }
    }
    vec_push(&v, 0);

    if (arg <= 0) {
        for (size_t i = v.len; i > 0; i--) {
            ip_push(ip, v.data[i - 1]);
        }
    } else if ((size_t)arg <= v.len) {
        ip_push(ip, v.data[arg - 1]);
    } else {
        size_t depth = (size_t)arg - v.len;
        Stack *toss = ip_toss(ip);
        if (depth <= toss->sp) {
            ip_push(ip, toss->data[toss->sp - depth]);
        } else {
            ip_push(ip, 0);
        }
    }
    free(v.data);
}

static void vm_init(VM *vm, int sandbox, int argc, char **argv) {
    memset(vm, 0, sizeof(*vm));
    space_init(&vm->space);
    vm->ip_cap = 8;
    vm->ips = (IP *)xcalloc(vm->ip_cap, sizeof(IP));
    vm->ip_count = 1;
    vm->next_ip_id = 1;
    ip_init(&vm->ips[0], 0);
    vm->sandbox = sandbox;
    vm->argc = argc;
    vm->argv = argv;
}

static void vm_free(VM *vm) {
    for (size_t i = 0; i < vm->ip_count; i++) ip_free(&vm->ips[i]);
    free(vm->ips);
    space_free(&vm->space);
    free(vm->hrti_tbl);
    free(vm->hrti_ids);
    free(vm->refs);
    memset(vm, 0, sizeof(*vm));
}

static void vm_remove_ip(VM *vm, size_t idx) {
    ip_free(&vm->ips[idx]);
    for (size_t i = idx; i + 1 < vm->ip_count; i++) {
        vm->ips[i] = vm->ips[i + 1];
    }
    vm->ip_count--;
}

static void vm_spawn_child(VM *vm, size_t parent_idx, int step_parent) {
    if (vm->ip_count == vm->ip_cap) {
        size_t ncap = vm->ip_cap * 2;
        vm->ips = (IP *)xrealloc(vm->ips, ncap * sizeof(IP));
        vm->ip_cap = ncap;
    }

    for (size_t i = vm->ip_count; i > parent_idx; i--) {
        vm->ips[i] = vm->ips[i - 1];
    }
    vm->ip_count++;
    IP *parent = &vm->ips[parent_idx + 1];
    IP *child = &vm->ips[parent_idx];
    ip_clone(child, parent, vm->next_ip_id++);
    ip_reflect(child);
    ip_step_raw(&vm->space, child);
    if (step_parent) ip_step_raw(&vm->space, parent);
}

static int exec_opcode(VM *vm, size_t ip_idx, int64_t c, int k_depth) {
    IP *ip = &vm->ips[ip_idx];
    switch (c) {
    case 32: case 'z': return 0;
    case '0': case '1': case '2': case '3': case '4':
    case '5': case '6': case '7': case '8': case '9':
        ip_push(ip, c - '0'); return 0;
    case 'a': case 'b': case 'c': case 'd': case 'e': case 'f':
        ip_push(ip, c - 'a' + 10); return 0;
    case '+': { int64_t b = ip_pop(ip), a = ip_pop(ip); ip_push(ip, (int64_t)((uint64_t)a + (uint64_t)b)); return 0; }
    case '-': { int64_t b = ip_pop(ip), a = ip_pop(ip); ip_push(ip, (int64_t)((uint64_t)a - (uint64_t)b)); return 0; }
    case '*': { int64_t b = ip_pop(ip), a = ip_pop(ip); ip_push(ip, (int64_t)((uint64_t)a * (uint64_t)b)); return 0; }
    case '/': { int64_t b = ip_pop(ip), a = ip_pop(ip); ip_push(ip, safe_div(a, b)); return 0; }
    case '%': { int64_t b = ip_pop(ip), a = ip_pop(ip); ip_push(ip, safe_mod(a, b)); return 0; }
    case '!': ip_push(ip, ip_pop(ip) == 0 ? 1 : 0); return 0;
    case '`': { int64_t b = ip_pop(ip), a = ip_pop(ip); ip_push(ip, a > b ? 1 : 0); return 0; }
    case '>': ip->dx = 1; ip->dy = 0; return 0;
    case '<': ip->dx = -1; ip->dy = 0; return 0;
    case '^': ip->dx = 0; ip->dy = -1; return 0;
    case 'v': ip->dx = 0; ip->dy = 1; return 0;
    case '?': {
        uint64_t r = rng_next() & 3;
        if (r == 0) { ip->dx = 1; ip->dy = 0; }
        else if (r == 1) { ip->dx = -1; ip->dy = 0; }
        else if (r == 2) { ip->dx = 0; ip->dy = 1; }
        else { ip->dx = 0; ip->dy = -1; }
        return 0;
    }
    case '_':
        if (ip_pop(ip) == 0) { ip->dx = 1; ip->dy = 0; }
        else { ip->dx = -1; ip->dy = 0; }
        return 0;
    case '|':
        if (ip_pop(ip) == 0) { ip->dx = 0; ip->dy = 1; }
        else { ip->dx = 0; ip->dy = -1; }
        return 0;
    case 'r': ip_reflect(ip); return 0;
    case '[': {
        int64_t ndx = ip->dy, ndy = -ip->dx;
        ip->dx = ndx; ip->dy = ndy;
        return 0;
    }
    case ']': {
        int64_t ndx = -ip->dy, ndy = ip->dx;
        ip->dx = ndx; ip->dy = ndy;
        return 0;
    }
    case 'w': {
        int64_t b = ip_pop(ip), a = ip_pop(ip);
        if (a < b) {
            int64_t ndx = ip->dy, ndy = -ip->dx;
            ip->dx = ndx; ip->dy = ndy;
        } else if (a > b) {
            int64_t ndx = -ip->dy, ndy = ip->dx;
            ip->dx = ndx; ip->dy = ndy;
        }
        return 0;
    }
    case 'x': {
        int64_t dy = ip_pop(ip), dx = ip_pop(ip);
        ip->dx = dx; ip->dy = dy;
        return 0;
    }
    case '"': ip->string_mode = 1; ip->last_was_space = 0; return 0;
    case '\'':
        ip_step_raw(&vm->space, ip);
        ip_push(ip, space_get(&vm->space, ip->x, ip->y));
        return 0;
    case 's': {
        int64_t val = ip_pop(ip);
        ip_step_raw(&vm->space, ip);
        space_put(&vm->space, ip->x, ip->y, val);
        return 0;
    }
    case ':': { int64_t v = ip_pop(ip); ip_push(ip, v); ip_push(ip, v); return 0; }
    case '\\': { int64_t b = ip_pop(ip), a = ip_pop(ip); ip_push(ip, b); ip_push(ip, a); return 0; }
    case '$': (void)ip_pop(ip); return 0;
    case 'n': ip_toss(ip)->sp = 0; return 0;
    case '.': { int64_t v = ip_pop(ip); printf("%lld ", (long long)v); return 0; }
    case ',': putchar((unsigned char)(ip_pop(ip) & 0xFF)); return 0;
    case '#': ip_step_raw(&vm->space, ip); return 0;
    case 'j': {
        int64_t n = ip_pop(ip);
        ip_jump_n(&vm->space, ip, n);
        return 0;
    }
    case ';': {
        int64_t cx = ip->x, cy = ip->y;
        int64_t guard = 0;
        for (;;) {
            ip_step_raw(&vm->space, ip);
            if (ip->x == cx && ip->y == cy) {
                fprintf(stderr, "rjakfis: unclosed ';' comment at (%lld, %lld)\n",
                        (long long)cx, (long long)cy);
                return -1;
            }
            if (space_get(&vm->space, ip->x, ip->y) == ';') break;
            if (++guard > MAX_STEPS_GUARD_COMMENT) {
                fprintf(stderr, "rjakfis: unclosed ';' comment at (%lld, %lld)\n",
                        (long long)cx, (long long)cy);
                return -1;
            }
        }
        return 0;
    }
    case 'g': {
        int64_t gy = ip_pop(ip) + ip->oy;
        int64_t gx = ip_pop(ip) + ip->ox;
        ip_push(ip, space_get(&vm->space, gx, gy));
        return 0;
    }
    case 'p': {
        int64_t py = ip_pop(ip) + ip->oy;
        int64_t px = ip_pop(ip) + ip->ox;
        int64_t val = ip_pop(ip);
        space_put(&vm->space, px, py, val);
        return 0;
    }
    case '{': {
        int64_t n = ip_pop(ip);
        if (ip->stack_count == ip->stack_cap) {
            ip->stack_cap *= 2;
            ip->stacks = (Stack *)xrealloc(ip->stacks, ip->stack_cap * sizeof(Stack));
        }
        Stack *old_toss = &ip->stacks[ip->stack_count - 1];
        Stack *new_toss = &ip->stacks[ip->stack_count];
        stack_init(new_toss);
        if (n > 0) {
            size_t un = (size_t)n;
            for (size_t i = 0; i < un; i++) {
                int64_t v = 0;
                if (old_toss->sp + i >= un) {
                    v = old_toss->data[old_toss->sp + i - un];
                }
                stack_push(new_toss, v);
            }
            old_toss->sp = (old_toss->sp > un) ? (old_toss->sp - un) : 0;
        } else if (n < 0) {
            int64_t cnt = -n;
            for (int64_t i = 0; i < cnt; i++) stack_push(old_toss, 0);
        }
        stack_push(old_toss, ip->ox);
        stack_push(old_toss, ip->oy);
        ip->stack_count++;
        int64_t svx = ip->x, svy = ip->y;
        ip_step_raw(&vm->space, ip);
        ip->ox = ip->x;
        ip->oy = ip->y;
        ip->x = svx;
        ip->y = svy;
        return 0;
    }
    case '}': {
        if (ip->stack_count <= 1) {
            ip_reflect(ip);
            return 0;
        }
        int64_t n = ip_pop(ip);
        Stack *toss = ip_toss(ip);
        Stack *soss = ip_soss(ip);
        ip->oy = stack_pop(soss);
        ip->ox = stack_pop(soss);
        if (n > 0) {
            size_t un = (size_t)n;
            for (size_t i = 0; i < un; i++) {
                int64_t v = 0;
                if (toss->sp + i >= un) {
                    v = toss->data[toss->sp + i - un];
                }
                stack_push(soss, v);
            }
        } else if (n < 0) {
            size_t un = (size_t)(-n);
            soss->sp = (soss->sp > un) ? (soss->sp - un) : 0;
        }
        stack_free(toss);
        ip->stack_count--;
        return 0;
    }
    case 'u': {
        if (ip->stack_count <= 1) {
            ip_reflect(ip);
            return 0;
        }
        int64_t n = ip_pop(ip);
        Stack *toss = ip_toss(ip);
        Stack *soss = ip_soss(ip);
        if (n > 0) {
            for (int64_t i = 0; i < n; i++) stack_push(toss, stack_pop(soss));
        } else if (n < 0) {
            for (int64_t i = 0; i < -n; i++) stack_push(soss, stack_pop(toss));
        }
        return 0;
    }
    case 'k': {
        if (k_depth >= MAX_K_DEPTH) {
            fprintf(stderr, "rjakfis: max 'k' recursion depth exceeded\n");
            return -1;
        }
        int64_t n = ip_pop(ip);
        if (n < 0) {
            ip_reflect(ip);
            return 0;
        }
        int64_t orig_x = ip->x, orig_y = ip->y;
        ip_step_raw(&vm->space, ip);
        if (ip_skip_ws_and_comments(&vm->space, ip) != 0) return -1;
        int64_t nx = ip->x, ny = ip->y;
        int64_t op = space_get(&vm->space, nx, ny);
        if (n == 0) {
            return 0;
        }

        ip->x = orig_x;
        ip->y = orig_y;
        if (op == 't') {
            for (int64_t i = 0; i < n; i++) {
                vm_spawn_child(vm, ip_idx + (size_t)i, 0);
            }
            ip = &vm->ips[ip_idx + (size_t)n];
            ip->x = nx;
            ip->y = ny;
            ip_step_raw(&vm->space, ip);
            return 2;
        }
        for (int64_t i = 0; i < n; i++) {
            int64_t cur_id = vm->ips[ip_idx].id;
            int rc = exec_opcode(vm, ip_idx, op, k_depth + 1);
            if (rc < 0) return -1;
            if (vm->halted) return 0;
            if (rc == 1) return 1;
            if (rc == 2) return 2;

            if (ip_idx >= vm->ip_count || vm->ips[ip_idx].id != cur_id) return 2;
            ip = &vm->ips[ip_idx];
        }
        if (ip->x == orig_x && ip->y == orig_y) {
            ip->x = nx;
            ip->y = ny;
        }
        return 0;
    }
    case 't': {
        vm_spawn_child(vm, ip_idx, 1);
        return 2;
    }
    case '(': {
        int64_t count = ip_pop(ip);
        uint32_t id = 0;
        for (int64_t i = 0; i < count; i++) {
            id = (id << 8) | (uint32_t)(ip_pop(ip) & 0xFF);
        }
        const FpDef *def = fp_lookup(id);
        if (!def) {
            ip_reflect(ip);
            return 0;
        }
        for (size_t i = 0; i < def->nbinds; i++) {
            fp_stack_push(&ip->fps[def->binds[i].ch - 'A'], id, def->binds[i].fn);
        }
        ip_push(ip, (int64_t)id);
        ip_push(ip, 1);
        return 0;
    }
    case ')': {
        int64_t count = ip_pop(ip);
        uint32_t id = 0;
        for (int64_t i = 0; i < count; i++) {
            id = (id << 8) | (uint32_t)(ip_pop(ip) & 0xFF);
        }
        const FpDef *def = fp_lookup(id);
        if (!def) {
            ip_reflect(ip);
            return 0;
        }
        for (size_t i = 0; i < def->nbinds; i++) {
            fp_stack_unload(&ip->fps[def->binds[i].ch - 'A'], id);
        }
        return 0;
    }
    case 'y':
        exec_sysinfo(vm, ip);
        return 0;
    case '~': {
        fflush(stdout);
        int ch = getchar();
        if (ch != EOF) ip_push(ip, (unsigned char)ch);
        else ip_reflect(ip);
        return 0;
    }
    case '&': {
        int64_t v = 0;
        if (read_int_stdin(&v)) ip_push(ip, v);
        else ip_reflect(ip);
        return 0;
    }
    case '=': {
        char *cmd = ip_pop_gnirts(ip);
        if (vm->sandbox) {
            free(cmd);
            ip_push(ip, -1);
            return 0;
        }
        int rc = run_shell(cmd);
        free(cmd);
        ip_push(ip, rc);
        return 0;
    }
    case 'i': {
        char *fname = ip_pop_gnirts(ip);
        int64_t flags = ip_pop(ip);
        int64_t vy = ip_pop(ip) + ip->oy;
        int64_t vx = ip_pop(ip) + ip->ox;
        if (vm->sandbox) {
            free(fname);
            ip_reflect(ip);
            return 0;
        }
        size_t len = 0;
        unsigned char *data = read_file_all(fname, &len);
        free(fname);
        if (!data) {
            ip_reflect(ip);
            return 0;
        }
        int64_t sx = 0, sy = 0;
        if (flags & 1) {
            for (size_t k = 0; k < len; k++) {
                space_put(&vm->space, vx + (int64_t)k, vy, data[k]);
            }
            sx = (int64_t)len;
            sy = len > 0 ? 1 : 0;
        } else {
            int64_t px = vx, py = vy, mx = vx;
            for (size_t k = 0; k < len; k++) {
                unsigned char b = data[k];
                if (b == 10) { py++; px = vx; }
                else if (b == 13) {}
                else {
                    space_put(&vm->space, px++, py, b);
                    if (px > mx) mx = px;
                }
            }
            sx = mx - vx;
            sy = py - vy + (px > vx ? 1 : 0);
        }
        free(data);
        ip_push(ip, sx);
        ip_push(ip, sy);
        ip_push(ip, vx - ip->ox);
        ip_push(ip, vy - ip->oy);
        return 0;
    }
    case 'o': {
        char *fname = ip_pop_gnirts(ip);
        int64_t flags = ip_pop(ip);
        int64_t vy = ip_pop(ip) + ip->oy;
        int64_t vx = ip_pop(ip) + ip->ox;
        int64_t sy = ip_pop(ip);
        int64_t sx = ip_pop(ip);
        if (vm->sandbox) {
            free(fname);
            ip_reflect(ip);
            return 0;
        }
        int rc = write_file_rect(&vm->space, fname, vx, vy, sx, sy, flags);
        free(fname);
        if (rc != 0) ip_reflect(ip);
        return 0;
    }
    case '@':
        return 1;
    case 'q':
        vm->exit_code = (int)ip_pop(ip);
        vm->halted = 1;
        return 0;
    default:
        if (c >= 'A' && c <= 'Z') {
            FpStack *fs = &ip->fps[c - 'A'];
            if (fs->sp > 0) {
                fs->data[fs->sp - 1].fn(vm, ip);
            } else {
                ip_reflect(ip);
            }
            return 0;
        }

        ip_reflect(ip);
        return 0;
    }
}

static int vm_run(VM *vm) {
    if (!vm->space.has_bounds) {
        return 0;
    }
    while (!vm->halted && vm->ip_count > 0) {
        size_t i = 0;
        while (i < vm->ip_count && !vm->halted) {
            IP *ip = &vm->ips[i];
            if (!ip->string_mode) {
                if (ip_skip_ws_and_comments(&vm->space, ip) != 0) {
                    return 2;
                }
            }
            int64_t c = space_get(&vm->space, ip->x, ip->y);
            if (ip->string_mode) {
                if (c == '"') {
                    ip->string_mode = 0;
                } else if (c == 32) {
                    if (!ip->last_was_space) {
                        ip_push(ip, 32);
                        ip->last_was_space = 1;
                    }
                } else {
                    ip_push(ip, c);
                    ip->last_was_space = 0;
                }
                ip_step_raw(&vm->space, ip);
                i++;
                continue;
            }
            size_t before = vm->ip_count;
            int rc = exec_opcode(vm, i, c, 0);
            if (rc < 0) return 2;
            if (vm->halted) break;
            if (rc == 1) {
                vm_remove_ip(vm, i);
                continue;
            }
            if (rc == 2) {
                i += vm->ip_count - before + 1;
                continue;
            }
            ip = &vm->ips[i];
            ip_step_raw(&vm->space, ip);
            i++;
        }
    }
    fflush(stdout);
    return vm->exit_code;
}

typedef struct {
    int has_payload;
    uint64_t stub_size;
    uint64_t payload_len;
    uint64_t flags;
    uint64_t total_size;
} TrailerInfo;

static int open_self_exe(const char *argv0) {
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd >= 0) return fd;
    return open(argv0, O_RDONLY);
}

static int inspect_trailer_fd(int fd, TrailerInfo *info) {
    memset(info, 0, sizeof(*info));
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    uint64_t fsz = (uint64_t)st.st_size;
    info->total_size = fsz;
    if (fsz < RJAKFIS_TRAILER_SIZE) return 0;

    if (lseek(fd, (off_t)(fsz - RJAKFIS_TRAILER_SIZE), SEEK_SET) < 0) return -1;
    unsigned char tr[RJAKFIS_TRAILER_SIZE];
    if (read_exact(fd, tr, RJAKFIS_TRAILER_SIZE) != 0) return -1;

    if (memcmp(tr + 16, RJAKFIS_MAGIC, 8) != 0) return 0;

    uint64_t plen = read_le64(tr);
    uint64_t flags = read_le64(tr + 8);
    if (plen > fsz - RJAKFIS_TRAILER_SIZE) return 0;
    uint64_t stub_sz = fsz - RJAKFIS_TRAILER_SIZE - plen;
    if (stub_sz == 0) return 0;

    info->has_payload = 1;
    info->stub_size = stub_sz;
    info->payload_len = plen;
    info->flags = flags;
    return 0;
}

static int cmd_build(const char *argv0, const char *prog_path,
                     const char *out_path, int sandbox) {
    size_t prog_len = 0;
    unsigned char *prog = read_file_all(prog_path, &prog_len);
    if (!prog) {
        fprintf(stderr, "rjakfis build: cannot read '%s': %s\n",
                prog_path, strerror(errno));
        return 2;
    }

    int self_fd = open_self_exe(argv0);
    if (self_fd < 0) {
        fprintf(stderr, "rjakfis build: cannot open executable stub: %s\n",
                strerror(errno));
        free(prog);
        return 2;
    }

    TrailerInfo ti;
    if (inspect_trailer_fd(self_fd, &ti) != 0) {
        fprintf(stderr, "rjakfis build: failed to inspect stub: %s\n",
                strerror(errno));
        close(self_fd);
        free(prog);
        return 2;
    }
    uint64_t stub_size = ti.has_payload ? ti.stub_size : ti.total_size;
    if (lseek(self_fd, 0, SEEK_SET) < 0) {
        fprintf(stderr, "rjakfis build: seek error: %s\n", strerror(errno));
        close(self_fd);
        free(prog);
        return 2;
    }

    size_t tmpl_len = strlen(out_path) + 16;
    char *tmp_path = (char *)xmalloc(tmpl_len);
    snprintf(tmp_path, tmpl_len, "%s.tmp.XXXXXX", out_path);
    int out_fd = mkstemp(tmp_path);
    if (out_fd < 0) {
        fprintf(stderr, "rjakfis build: cannot create temp file for '%s': %s\n",
                out_path, strerror(errno));
        free(tmp_path);
        close(self_fd);
        free(prog);
        return 2;
    }

    unsigned char buf[65536];
    uint64_t rem = stub_size;
    while (rem > 0) {
        size_t chunk = rem > sizeof(buf) ? sizeof(buf) : (size_t)rem;
        if (read_exact(self_fd, buf, chunk) != 0 ||
            write_exact(out_fd, buf, chunk) != 0) {
            fprintf(stderr, "rjakfis build: copy error: %s\n", strerror(errno));
            close(out_fd);
            unlink(tmp_path);
            free(tmp_path);
            close(self_fd);
            free(prog);
            return 2;
        }
        rem -= chunk;
    }
    close(self_fd);

    if (prog_len > 0 && write_exact(out_fd, prog, prog_len) != 0) {
        fprintf(stderr, "rjakfis build: payload write error: %s\n", strerror(errno));
        close(out_fd);
        unlink(tmp_path);
        free(tmp_path);
        free(prog);
        return 2;
    }

    unsigned char tr[RJAKFIS_TRAILER_SIZE];
    write_le64(tr, (uint64_t)prog_len);
    write_le64(tr + 8, sandbox ? RJAKFIS_FLAG_SANDBOX : UINT64_C(0));
    memcpy(tr + 16, RJAKFIS_MAGIC, 8);
    if (write_exact(out_fd, tr, RJAKFIS_TRAILER_SIZE) != 0) {
        fprintf(stderr, "rjakfis build: trailer write error: %s\n", strerror(errno));
        close(out_fd);
        unlink(tmp_path);
        free(tmp_path);
        free(prog);
        return 2;
    }

    if (fchmod(out_fd, 0755) != 0 || close(out_fd) != 0) {
        fprintf(stderr, "rjakfis build: finalize error: %s\n", strerror(errno));
        unlink(tmp_path);
        free(tmp_path);
        free(prog);
        return 2;
    }

    if (rename(tmp_path, out_path) != 0) {
        fprintf(stderr, "rjakfis build: rename '%s' failed: %s\n",
                out_path, strerror(errno));
        unlink(tmp_path);
        free(tmp_path);
        free(prog);
        return 2;
    }

    fprintf(stderr, "rjakfis: built '%s' (stub=%llu B, payload=%zu B, total=%llu B%s)\n",
            out_path, (unsigned long long)stub_size, prog_len,
            (unsigned long long)(stub_size + prog_len + RJAKFIS_TRAILER_SIZE),
            sandbox ? ", sandboxed" : "");
    free(tmp_path);
    free(prog);
    return 0;
}

static int cmd_info(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "rjakfis info: cannot open '%s': %s\n",
                path, strerror(errno));
        return 2;
    }
    TrailerInfo ti;
    int rc = inspect_trailer_fd(fd, &ti);
    close(fd);
    if (rc != 0) {
        fprintf(stderr, "rjakfis info: cannot inspect '%s'\n", path);
        return 2;
    }
    if (!ti.has_payload) {
        printf("%s: clean rjakfis stub / no embedded payload (%llu bytes)\n",
               path, (unsigned long long)ti.total_size);
    } else {
        printf("%s: bundled Funge-98 binary\n"
               "  stub:    %llu bytes\n"
               "  payload: %llu bytes\n"
               "  trailer: %d bytes\n"
               "  total:   %llu bytes\n"
               "  sandbox: %s\n",
               path,
               (unsigned long long)ti.stub_size,
               (unsigned long long)ti.payload_len,
               RJAKFIS_TRAILER_SIZE,
               (unsigned long long)ti.total_size,
               (ti.flags & RJAKFIS_FLAG_SANDBOX) ? "yes" : "no");
    }
    return 0;
}

static int cmd_extract(const char *bin_path, const char *out_path) {
    int fd = open(bin_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "rjakfis extract: cannot open '%s': %s\n",
                bin_path, strerror(errno));
        return 2;
    }
    TrailerInfo ti;
    if (inspect_trailer_fd(fd, &ti) != 0 || !ti.has_payload) {
        fprintf(stderr, "rjakfis extract: '%s' has no embedded payload\n", bin_path);
        close(fd);
        return 2;
    }
    if (lseek(fd, (off_t)ti.stub_size, SEEK_SET) < 0) {
        close(fd);
        return 2;
    }
    size_t tmpl_len = strlen(out_path) + 16;
    char *tmp_path = (char *)xmalloc(tmpl_len);
    snprintf(tmp_path, tmpl_len, "%s.tmp.XXXXXX", out_path);
    int out_fd = mkstemp(tmp_path);
    if (out_fd < 0) {
        fprintf(stderr, "rjakfis extract: cannot create '%s': %s\n",
                out_path, strerror(errno));
        free(tmp_path);
        close(fd);
        return 2;
    }
    unsigned char buf[65536];
    uint64_t rem = ti.payload_len;
    int failed = 0;
    while (rem > 0 && !failed) {
        size_t chunk = rem > sizeof(buf) ? sizeof(buf) : (size_t)rem;
        if (read_exact(fd, buf, chunk) != 0 ||
            write_exact(out_fd, buf, chunk) != 0) {
            failed = 1;
        }
        rem -= chunk;
    }
    close(fd);
    if (fchmod(out_fd, 0644) != 0) failed = 1;
    if (close(out_fd) != 0) failed = 1;
    if (!failed && rename(tmp_path, out_path) != 0) failed = 1;
    if (failed) {
        fprintf(stderr, "rjakfis extract: I/O error: %s\n", strerror(errno));
        unlink(tmp_path);
    }
    free(tmp_path);
    return failed ? 2 : 0;
}

static void print_usage(const char *argv0) {
    fprintf(stderr,
        "rjakfis - Funge-98 interpreter & single-file bundler\n"
        "Usage:\n"
        "  %s run [-s] [--] <prog.b98> [args...]\n"
        "  %s build [-s] <prog.b98> -o <output_binary>\n"
        "  %s info <binary>\n"
        "  %s extract <bundled_binary> -o <out.b98>\n"
        "  %s [-s] <prog.b98> [args...]\n"
        "Options:\n"
        "  -s   sandbox mode (disables '=', 'i', 'o')\n"
        "Built-in fingerprints: NULL, ROMA, MODU, BOOL, REFC, HRTI\n",
        argv0, argv0, argv0, argv0, argv0);
}

int main(int argc, char **argv) {
    rng_seed();

    int self_fd = open_self_exe(argv[0]);
    if (self_fd >= 0) {
        TrailerInfo ti;
        int rc = inspect_trailer_fd(self_fd, &ti);
        if (rc == 0 && ti.has_payload) {
            if (ti.payload_len > (uint64_t)MAX_SPACE_IO_BYTES ||
                lseek(self_fd, (off_t)ti.stub_size, SEEK_SET) < 0) {
                close(self_fd);
                die_msg("invalid embedded payload");
            }
            unsigned char *payload = (unsigned char *)xmalloc((size_t)ti.payload_len + 1);
            if (ti.payload_len > 0 &&
                read_exact(self_fd, payload, (size_t)ti.payload_len) != 0) {
                free(payload);
                close(self_fd);
                die_msg("failed to read embedded payload");
            }
            payload[ti.payload_len] = '\0';
            close(self_fd);

            VM vm;
            vm_init(&vm, (ti.flags & RJAKFIS_FLAG_SANDBOX) != 0, argc, argv);
            space_load_program(&vm.space, payload, (size_t)ti.payload_len);
            free(payload);
            int exit_rc = vm_run(&vm);
            vm_free(&vm);
            return exit_rc;
        }
        close(self_fd);
    }

    if (argc < 2) {
        print_usage(argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "help") == 0) {
        print_usage(argv[0]);
        return 0;
    }

    if (strcmp(argv[1], "info") == 0) {
        if (argc != 3) { print_usage(argv[0]); return 2; }
        return cmd_info(argv[2]);
    }

    if (strcmp(argv[1], "extract") == 0) {
        const char *bin_p = NULL, *out_p = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
                out_p = argv[++i];
            } else if (!bin_p) {
                bin_p = argv[i];
            } else if (!out_p) {
                out_p = argv[i];
            } else {
                print_usage(argv[0]);
                return 2;
            }
        }
        if (!bin_p || !out_p) { print_usage(argv[0]); return 2; }
        return cmd_extract(bin_p, out_p);
    }

    if (strcmp(argv[1], "build") == 0) {
        int sandbox = 0;
        const char *prog_p = NULL, *out_p = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-s") == 0) {
                sandbox = 1;
            } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
                out_p = argv[++i];
            } else if (!prog_p) {
                prog_p = argv[i];
            } else if (!out_p) {
                out_p = argv[i];
            } else {
                print_usage(argv[0]);
                return 2;
            }
        }
        if (!prog_p || !out_p) { print_usage(argv[0]); return 2; }
        return cmd_build(argv[0], prog_p, out_p, sandbox);
    }

    int idx = 1;
    if (strcmp(argv[1], "run") == 0) idx = 2;
    int sandbox = 0;
    while (idx < argc) {
        if (strcmp(argv[idx], "-s") == 0) { sandbox = 1; idx++; }
        else if (strcmp(argv[idx], "--") == 0) { idx++; break; }
        else break;
    }
    if (idx >= argc) {
        print_usage(argv[0]);
        return 2;
    }

    const char *prog_path = argv[idx];
    size_t prog_len = 0;
    unsigned char *prog = read_file_all(prog_path, &prog_len);
    if (!prog) {
        fprintf(stderr, "rjakfis: cannot read '%s': %s\n",
                prog_path, strerror(errno));
        return 2;
    }

    VM vm;
    vm_init(&vm, sandbox, argc - idx, argv + idx);
    space_load_program(&vm.space, prog, prog_len);
    free(prog);
    int exit_rc = vm_run(&vm);
    vm_free(&vm);
    return exit_rc;
}
