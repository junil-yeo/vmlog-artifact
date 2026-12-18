// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_parser.c — clean VMLog Record ABI decoder
 *
 * The record ABI is vmlog_abi.h, which the guest module and kvm-intel compile
 * against as well: it is the single source of truth for the wire format, and
 * this decoder is written to it.
 *
 * Hard rules:
 *   - record_id-driven only.
 *   - physical slot is [trans_header:8B][BPF_chunk:40B].
 *   - trans_header is [seq56:7B][vcpu:1B]; seq is compared only same-vCPU.
 *   - base chunk is [rec_meta:1B][ts(TSC):8B][width_desc:1B][payload:30B].
 *   - body chunk is [owner_tid:4B][meta:1B][idxlo:1B][payload:34B].
 *   - BODY_MAGIC is a fast filter only; accept bodies only when expected.
 */
 #define _GNU_SOURCE
 #include <dirent.h>
 #include <errno.h>
 #include <inttypes.h>
 #include <limits.h>
 #include <stdbool.h>
 #include <stddef.h>
 #include <stdint.h>
 #include <stdio.h>
 #include <stdlib.h>
 #include <string.h>
 #include <time.h>
 #include <sys/stat.h>
 #include <unistd.h>
 #include <stdarg.h>
 #include <fcntl.h>
 #include <zstd.h>

 /* vmlog_abi.h uses kernel-style u8/u16/u32/u64 — bridge for userspace builds */
 typedef uint8_t  u8;
 typedef uint16_t u16;
 typedef uint32_t u32;
 typedef uint64_t u64;

 #include "vmlog_abi.h"

 /* ============================================================
  * 1. Includes / constants / compile-time ABI checks
  * ============================================================ */

 #define VMLOG_REC_MAX          RECORD_ID_MAX
 #define DISK_META_SIZE         8U
 #define ARRAY_SIZE(x)          (sizeof(x) / sizeof((x)[0]))
 #define SEQ56_MASK             0x00ffffffffffffffULL
 #define S_TEXT_BUF_MAX         ((size_t)BODY_STREAM_MAX_CHUNKS * BODY_PAYLOAD_SIZE)
 #define ERR_BUCKETS            96U
 #ifndef MAX_VCPUS_VIEWER
 #define MAX_VCPUS_VIEWER     256U   /* must match kvm VMLOG_VCPUS_PER_VM: a
                                   * lower bound would drop every vCPU above it
                                   * from the counters without saying so */
 #endif
 #ifndef STAGING_FULL_SYSFS
 #define STAGING_FULL_SYSFS "/sys/module/vmlog_flusher/parameters/staging_full_count"
 #endif
 
 _Static_assert(BPF_CHUNK_SIZE == 40UL, "BPF_CHUNK_SIZE must be 40");
 _Static_assert(TRANS_HEADER_SIZE == 8UL, "TRANS_HEADER_SIZE must be 8");
 _Static_assert(SLOT_SIZE == 48UL, "SLOT_SIZE must be 48");
 _Static_assert(BASE_HDR_SIZE == 10U, "BASE_HDR_SIZE must be 10");
 _Static_assert(BASE_PAYLOAD_CAP == 30U, "BASE_PAYLOAD_CAP must be 30");
 _Static_assert(BODY_HDR_SIZE == 6U, "BODY_HDR_SIZE must be 6");
 _Static_assert(BODY_PAYLOAD_SIZE == 34U, "BODY_PAYLOAD_SIZE must be 34");
 _Static_assert(BODY_TYPE_A == 0U, "BODY_TYPE_A must be 0");
 _Static_assert(BODY_TYPE_S == 1U, "BODY_TYPE_S must be 1");
 _Static_assert(BODY_TYPE_D == 2U, "BODY_TYPE_D must be 2");
 _Static_assert(BODY_TYPE_SA == 3U, "BODY_TYPE_SA must be 3");
 _Static_assert(RECORD_ID_MAX == 109, "VMLog record_id coverage: 107 + kev hardening (107-108)");
 _Static_assert(EXEC_ARGC_MAX == 256U, "EXEC_ARGC_MAX must be 256 (C1 argc is 1 byte)");
 _Static_assert(BODY_STREAM_MAX_CHUNKS == 2048U, "BODY_STREAM_MAX_CHUNKS must be 2048");
 _Static_assert(BODY_IDX_MAX == 2047U, "BODY_IDX_MAX must be 2047 (11-bit body_idx)");
 
 /* ============================================================
  * 2. Options / stats / error buckets
  * ============================================================ */
 
 struct parser_options {
	 bool show_all;
	 bool sample;
	 bool debug;
	 bool summary;
	 bool check_only;
	 bool meta;
	 bool pid_filter_on;
	 uint32_t pid_filter;
 };
 
 struct parser_stats {
	 uint64_t files_seen;
	 uint64_t slots_seen;

	 uint64_t bases_seen;
	 uint64_t records_emitted;
	 uint64_t records_unhealthy;

	 uint64_t base_broken;
	 uint64_t body_broken;
	 uint64_t unknown_record_id;

	 uint64_t body_consumed;
	 uint64_t body_missing;
	 uint64_t body_orphan;

	 /* per-vCPU sequence checks (streaming reader): each slot carries the
	  * next seq56 of its vCPU, so a jump is a lost slot and a repeat or a
	  * step back is a duplicated or misplaced one. */
	 uint64_t seq_gaps;        /* places where seq56 jumped forward */
	 uint64_t seq_missing;     /* slots those jumps skip */
	 uint64_t seq_dup;         /* slot repeats the previous seq56 */
	 uint64_t seq_backward;    /* seq56 below the previous one */
	 uint64_t seq_wild;        /* seq56 too far from its neighbours to be a
	                            * lost or moved slot: a damaged header */

	 uint64_t filtered;

	 uint64_t records_derived;
	 uint64_t derived_birth;
	 uint64_t derived_thread_birth;
	 uint64_t derived_exec_rebirth;
 };
 
 struct err_bucket {
	 const char *kind;
	 uint8_t record_id;
	 uint8_t vcpu;
	 uint32_t tid;
	 uint64_t first_seq56;
	 uint64_t first_slot;
	 uint64_t count;
 };
 
 static struct parser_options g_opt = {
	 .summary = true,
 };
 static struct parser_stats g_stats;
 static uint64_t g_output_seq;

/* --- relative-time display (raw TSC stays in the on-disk log; this is display-only) --- */
static uint64_t g_ts0 = UINT64_MAX;   /* min TSC across records = relative-time anchor */
static uint64_t g_tsc_khz;            /* invariant TSC frequency (kHz), lazily calibrated */
static uint64_t calibrate_tsc_khz(void);

/* "+SS.uuuuuu" seconds since the first record (microsecond precision). */
static const char *fmt_rel(uint64_t ts)
{
	static char buf[32];
	double sec = 0.0;
	if (!g_tsc_khz)                       /* lazy: only when records are actually shown */
		g_tsc_khz = calibrate_tsc_khz();
	if (g_tsc_khz && g_ts0 != UINT64_MAX && ts >= g_ts0)
		sec = (double)(ts - g_ts0) / ((double)g_tsc_khz * 1000.0);
	snprintf(buf, sizeof buf, "+%.6f", sec);
	return buf;
}

/* Self-calibrate the invariant TSC rate. Under KVM invariant-TSC passthrough the
 * host TSC rate == the guest's rdtsc rate, so measuring it here (host) is correct
 * for the guest TSC values in the log. Measured once at startup. */
static uint64_t calibrate_tsc_khz(void)
{
	struct timespec t0, t1, req = { 0, 50L * 1000 * 1000 };  /* 50 ms */
	unsigned lo, hi;
	uint64_t c0, c1;
	double ns;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	__asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
	c0 = ((uint64_t)hi << 32) | lo;
	nanosleep(&req, NULL);
	__asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
	c1 = ((uint64_t)hi << 32) | lo;
	clock_gettime(CLOCK_MONOTONIC, &t1);

	ns = (double)(t1.tv_sec - t0.tv_sec) * 1e9 + (double)(t1.tv_nsec - t0.tv_nsec);
	if (ns <= 0.0)
		return 0;
	return (uint64_t)((double)(c1 - c0) / ns * 1e6);  /* ticks/ns * 1e6 = kHz */
}
 static struct err_bucket g_errs[ERR_BUCKETS];
 static unsigned g_nerrs;
 
 static void err_hist_add(const char *kind, uint8_t record_id, uint8_t vcpu,
						  uint32_t tid, uint64_t seq56, uint64_t slot_index)
 {
	 unsigned i;
 
	 if (!g_opt.debug)
		 return;
 
	 for (i = 0; i < g_nerrs; i++) {
		 if (!strcmp(g_errs[i].kind, kind) &&
			 g_errs[i].record_id == record_id &&
			 g_errs[i].vcpu == vcpu &&
			 g_errs[i].tid == tid) {
			 g_errs[i].count++;
			 return;
		 }
	 }
 
	 if (g_nerrs >= ERR_BUCKETS)
		 return;
 
	 g_errs[g_nerrs].kind = kind;
	 g_errs[g_nerrs].record_id = record_id;
	 g_errs[g_nerrs].vcpu = vcpu;
	 g_errs[g_nerrs].tid = tid;
	 g_errs[g_nerrs].first_seq56 = seq56;
	 g_errs[g_nerrs].first_slot = slot_index;
	 g_errs[g_nerrs].count = 1;
	 g_nerrs++;
 }
 
 /* ============================================================
  * 3. Primitive LE readers / signed varint / width helpers
  * ============================================================ */
 
 struct cursor {
	 const uint8_t *p;
	 size_t len;
	 size_t off;
 };
 
 static uint16_t read_le16(const uint8_t *p)
 {
	 uint16_t v;
	 memcpy(&v, p, sizeof(v));
 #if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	 v = __builtin_bswap16(v);
 #endif
	 return v;
 }
 
 static uint32_t read_le32(const uint8_t *p)
 {
	 uint32_t v;
	 memcpy(&v, p, sizeof(v));
 #if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	 v = __builtin_bswap32(v);
 #endif
	 return v;
 }
 
 static uint64_t read_le64(const uint8_t *p)
 {
	 uint64_t v;
	 memcpy(&v, p, sizeof(v));
 #if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	 v = __builtin_bswap64(v);
 #endif
	 return v;
 }
 
 static unsigned width_bytes_from_code(uint8_t code)
 {
	 switch (code & 3U) {
	 case 0: return 1;
	 case 1: return 2;
	 case 2: return 4;
	 default: return 8;
	 }
 }
 
 static uint8_t width_code_at(uint8_t width_desc, unsigned field_idx)
 {
	 /* field_idx: 0=pidtid, 1=A1, 2=A2, 3=A3 */
	 unsigned shift = (3U - field_idx) * 2U;
	 return (uint8_t)((width_desc >> shift) & 3U);
 }
 
 static int64_t sign_extend_u64(uint64_t v, unsigned nbytes)
 {
	 unsigned bits;
	 uint64_t mask;
 
	 if (nbytes >= 8)
		 return (int64_t)v;
 
	 bits = nbytes * 8U;
	 mask = 1ULL << (bits - 1U);
	 return (int64_t)((v ^ mask) - mask);
 }
 
 static bool cursor_read_iwidth(struct cursor *c, uint8_t width_code, int64_t *out)
 {
	 unsigned n = width_bytes_from_code(width_code);
	 uint64_t v = 0;
 
	 if (c->off + n > c->len)
		 return false;
 
	 switch (n) {
	 case 1: v = c->p[c->off]; break;
	 case 2: v = read_le16(c->p + c->off); break;
	 case 4: v = read_le32(c->p + c->off); break;
	 case 8: v = read_le64(c->p + c->off); break;
	 default: return false;
	 }
 
	 c->off += n;
	 *out = sign_extend_u64(v, n);
	 return true;
 }
 
 static bool cursor_read_u8(struct cursor *c, uint8_t *out)
 {
	 if (c->off + 1 > c->len)
		 return false;
	 *out = c->p[c->off++];
	 return true;
 }
 
 static bool cursor_read_fixed64(struct cursor *c, int64_t *out)
 {
	 uint64_t v;
 
	 if (c->off + 8 > c->len)
		 return false;
	 v = read_le64(c->p + c->off);
	 c->off += 8;
	 *out = (int64_t)v;
	 return true;
 }
 
 static bool cursor_read_bytes(struct cursor *c, const uint8_t **out, size_t n)
 {
	 if (c->off + n > c->len)
		 return false;
	 *out = c->p + c->off;
	 c->off += n;
	 return true;
 }
 
 static char *string_from_wire_bytes(const uint8_t *bytes, size_t n)
 {
	 size_t out_len = n;
	 char *s;
 
	 while (out_len > 0 && bytes[out_len - 1] == '\0')
		 out_len--;
 
	 s = calloc(out_len + 1, 1);
	 if (!s)
		 return NULL;
	 if (out_len)
		 memcpy(s, bytes, out_len);
	 s[out_len] = '\0';
	 return s;
 }
 
 static char *string_from_captured_stream(const uint8_t *bytes, size_t n)
 {
	 size_t out_len = 0;
	 char *s;
 
	 while (out_len < n && bytes[out_len] != '\0')
		 out_len++;
 
	 s = calloc(out_len + 1, 1);
	 if (!s)
		 return NULL;
	 if (out_len)
		 memcpy(s, bytes, out_len);
	 s[out_len] = '\0';
	 return s;
 }
 
 /* ============================================================
  * 4. Physical slot model / file reader
  * ============================================================ */
 
 /* 72 bytes, one per slot of every file read: the trans header is seq56 and
  * vcpu again, the live position equals the slot index in both readers, and
  * the live count is one number per file (g_file_live_count). */
 typedef struct slot {
	 uint64_t seq56;
	 uint64_t global_index;
	 uint64_t file_slot_index;  /* physical ring slot index inside the file. */
	 uint8_t bpf[BPF_CHUNK_SIZE];
	 unsigned file_index;
	 uint8_t vcpu;
	 bool consumed;
 } slot_t;

 static bool g_streaming;          /* set when the one input file is a compressed container */
 static bool g_stream_allowed;     /* one input file: main() allows streaming */
 static bool stream_feed(const uint8_t raw[SLOT_SIZE], unsigned file_index,
			 uint64_t file_slot_index);

 #define MAX_INPUT_FILES 4096U
 static uint64_t g_file_live_count[MAX_INPUT_FILES];  /* live slots reported by disk metadata. */
 
 typedef struct slot_vec {
	 slot_t *v;
	 size_t n;
	 size_t cap;
 } slot_vec_t;
 
 static void slot_vec_free(slot_vec_t *sv)
 {
	 free(sv->v);
	 memset(sv, 0, sizeof(*sv));
 }
 
 static bool slot_vec_reserve(slot_vec_t *sv, size_t need)
 {
	 slot_t *nv;
	 size_t ncap;
 
	 if (need <= sv->cap)
		 return true;
 
	 ncap = sv->cap ? sv->cap * 2U : 4096U;
	 while (ncap < need)
		 ncap *= 2U;
 
	 nv = realloc(sv->v, ncap * sizeof(*sv->v));
	 if (!nv)
		 return false;
	 sv->v = nv;
	 sv->cap = ncap;
	 return true;
 }
 
 /* Grow to exactly need slots (used when the count is known up front). */
 static bool slot_vec_reserve_exact(slot_vec_t *sv, size_t need)
 {
	 slot_t *nv;

	 if (need <= sv->cap)
		 return true;
	 nv = realloc(sv->v, need * sizeof(*sv->v));
	 if (!nv)
		 return false;
	 sv->v = nv;
	 sv->cap = need;
	 return true;
 }

 static bool slot_vec_push(slot_vec_t *sv, const uint8_t raw[SLOT_SIZE],
						   unsigned file_index, uint64_t file_slot_index,
						   uint64_t file_live_pos, uint64_t file_live_count)
 {
	 slot_t *s;
 
	 if (!slot_vec_reserve(sv, sv->n + 1U))
		 return false;
 
	 s = &sv->v[sv->n];
	 memset(s, 0, sizeof(*s));
	 {
		 uint64_t th = read_le64(raw);

		 s->seq56 = th & SEQ56_MASK;
		 s->vcpu = (uint8_t)(th >> 56);
	 }
	 memcpy(s->bpf, raw + TRANS_HEADER_SIZE, BPF_CHUNK_SIZE);
	 s->global_index = sv->n;
	 s->file_slot_index = file_slot_index;
	 (void)file_live_pos;   /* equals file_slot_index in both readers */
	 if (file_index < MAX_INPUT_FILES)
		 g_file_live_count[file_index] = file_live_count;
	 s->file_index = file_index;
	 sv->n++;
	 return true;
 }
 
 static void debug_dump_slot(const char *kind, const slot_t *s,
	const char *fmt, ...)
{
	unsigned int i;
	va_list ap;

	if (!g_opt.debug)
	return;

	fprintf(stderr,
	"\n[debug:%s] file_idx=%u global_slot=%" PRIu64
	" ring_slot=%" PRIu64 " live_pos=%" PRIu64 "/%" PRIu64
	" vcpu=%u seq=%" PRIu64,
	kind,
	s->file_index,
	s->global_index,
	s->file_slot_index,
	s->file_slot_index,
	s->file_index < MAX_INPUT_FILES ? g_file_live_count[s->file_index] : 0,
	s->vcpu,
	s->seq56);

	if (fmt) {
	fprintf(stderr, " ");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	}

	fprintf(stderr,
	"\n  trans_header=0x%016" PRIx64
	" base_meta=0x%02x rec_id=%u width_desc=0x%02x"
	" body_owner_tid=%u body_meta=0x%02x body_idxlo=0x%02x",
	s->seq56 | ((uint64_t)s->vcpu << 56),
	s->bpf[BASE_OFF_META],
	(unsigned)(s->bpf[BASE_OFF_META] & RECORD_ID_MASK),
	s->bpf[BASE_OFF_WIDTH_DESC],
	read_le32(s->bpf + BODY_OFF_OWNER_TID),
	s->bpf[BODY_OFF_META],
	s->bpf[BODY_OFF_IDXLO]);

	fprintf(stderr, "\n  bpf:");
	for (i = 0; i < BPF_CHUNK_SIZE; i++) {
	if ((i % 8U) == 0)
	fprintf(stderr, "\n    %02u:", i);
	fprintf(stderr, " %02x", s->bpf[i]);
	}
	fprintf(stderr, "\n");
}

 static bool raw_slot_is_zero(const uint8_t raw[SLOT_SIZE])
 {
	 size_t i;
 
	 for (i = 0; i < SLOT_SIZE; i++) {
		 if (raw[i] != 0)
			 return false;
	 }
	 return true;
 }
 
 static bool file_size_of(FILE *fp, uint64_t *size_out)
 {
	 struct stat st;
 
	 if (fstat(fileno(fp), &st) < 0)
		 return false;
	 if (st.st_size < 0)
		 return false;
	 *size_out = (uint64_t)st.st_size;
	 return true;
 }
 
 struct disk_meta_info {
	 const char *path;
	 uint64_t file_size;
	 uint64_t written_slots;
	 uint64_t pushed;
	 uint64_t zero_skipped;
 };
 
 /*
  * crc32 matching the Linux kernel crc32() used by the flusher: reflected
  * polynomial 0xEDB88320, seed 0, no final inversion.  Integrity aid only.
  */
 static uint32_t vmlog_crc32(const uint8_t *p, size_t n)
 {
	 uint32_t crc = 0;
	 size_t i;
	 int k;

	 for (i = 0; i < n; i++) {
		 crc ^= p[i];
		 for (k = 0; k < 8; k++)
			 crc = (crc >> 1) ^ (0xEDB88320U & (uint32_t)(-(int32_t)(crc & 1U)));
	 }
	 return crc;
 }

 /*
  * Read a zstd-framed container file (VMLog compressed on-disk container ABI).
  * The 8B file magic has already been consumed by the caller.  Walks frames to
  * EOF, decompresses each into raw physical slots, and feeds them into the SAME
  * slot_vec_push() path used for legacy raw files.  A truncated trailing frame
  * (crash tail) is dropped; all preceding whole frames stay valid.
  */
 static bool read_slots_compressed(slot_vec_t *sv, FILE *fp, unsigned file_index)
 {
	 uint8_t hdr[VMLOG_ZFRAME_HDR_SIZE];
	 uint8_t *comp = NULL, *rawb = NULL;
	 size_t comp_cap = 0, raw_cap = 0;
	 uint64_t gslot = 0, frames = 0;
	 bool ok = true;
	 struct stat st;
	 off_t fsize = fstat(fileno(fp), &st) == 0 ? st.st_size : -1;

	 if (fseeko(fp, (off_t)VMLOG_ZSTD_FILE_MAGIC_SIZE, SEEK_SET) < 0) {
		 fprintf(stderr, "seek past file magic: %s\n", strerror(errno));
		 return false;
	 }

	 /* Count the slots from the frame headers first and size the slot array
	  * once, so it is not grown by doubling (which briefly holds old and new
	  * copies). Reading only the headers costs milliseconds. */
	 if (!g_streaming) {
		 uint64_t want = 0;

		 while (fread(hdr, 1, sizeof(hdr), fp) == sizeof(hdr) &&
			read_le32(hdr + VMLOG_ZFRAME_OFF_MAGIC) == VMLOG_ZFRAME_MAGIC) {
			 want += read_le32(hdr + VMLOG_ZFRAME_OFF_RAW_LEN) / SLOT_SIZE;
			 if (fseeko(fp, (off_t)read_le32(hdr + VMLOG_ZFRAME_OFF_COMP_LEN), SEEK_CUR) < 0)
				 break;
		 }
		 /* Only a size hint: headers may be damaged, and the array still
		  * grows as slots come. */
		 (void)slot_vec_reserve_exact(sv, sv->n + want);
		 clearerr(fp);
		 if (fseeko(fp, (off_t)VMLOG_ZSTD_FILE_MAGIC_SIZE, SEEK_SET) < 0) {
			 fprintf(stderr, "seek past file magic: %s\n", strerror(errno));
			 return false;
		 }
	 }

	 for (;;) {
		 size_t r = fread(hdr, 1, sizeof(hdr), fp);
		 uint32_t magic, raw_len, comp_len, crc_hdr;
		 uint8_t method;
		 uint32_t off;

		 if (r == 0)
			 break;                    /* clean EOF */
		 if (r < sizeof(hdr)) {
			 fprintf(stderr, "warn: truncated frame header (%zu/%u) — dropping tail\n",
				 r, (unsigned)VMLOG_ZFRAME_HDR_SIZE);
			 break;
		 }

		 magic = read_le32(hdr + VMLOG_ZFRAME_OFF_MAGIC);
		 if (magic != VMLOG_ZFRAME_MAGIC) {
			 fprintf(stderr, "frame magic mismatch 0x%08x at frame %" PRIu64 "\n",
				 magic, frames);
			 ok = false;
			 break;
		 }
		 raw_len  = read_le32(hdr + VMLOG_ZFRAME_OFF_RAW_LEN);
		 comp_len = read_le32(hdr + VMLOG_ZFRAME_OFF_COMP_LEN);
		 method   = hdr[VMLOG_ZFRAME_OFF_METHOD];
		 crc_hdr  = read_le32(hdr + VMLOG_ZFRAME_OFF_CRC32);

		 if (raw_len == 0 || (raw_len % SLOT_SIZE) != 0) {
			 fprintf(stderr, "bad raw_len=%u (not a slot multiple)\n", raw_len);
			 ok = false;
			 break;
		 }
		 /* A payload longer than the rest of the file is a cut-off tail:
		  * say so without allocating for it. */
		 if (fsize >= 0) {
			 off_t pos = ftello(fp);

			 if (pos >= 0 && (uint64_t)comp_len > (uint64_t)(fsize - pos)) {
				 fprintf(stderr, "warn: truncated frame payload (%jd/%u) — dropping tail\n",
					 (intmax_t)(fsize - pos), comp_len);
				 break;
			 }
		 }
		 if (comp_len > comp_cap) {
			 uint8_t *nc = realloc(comp, comp_len);

			 if (!nc) { fprintf(stderr, "oom comp buf\n"); ok = false; break; }
			 comp = nc; comp_cap = comp_len;
		 }

		 r = fread(comp, 1, comp_len, fp);
		 if (r < comp_len) {
			 fprintf(stderr, "warn: truncated frame payload (%zu/%u) — dropping tail\n",
				 r, comp_len);
			 break;
		 }
		 /* The raw size must match what the zstd frame itself records. */
		 if (method == VMLOG_ZFRAME_METHOD_ZSTD) {
			 unsigned long long cs = ZSTD_getFrameContentSize(comp, comp_len);

			 if (cs != ZSTD_CONTENTSIZE_UNKNOWN && cs != (unsigned long long)raw_len) {
				 fprintf(stderr, "zstd decode failed frame %" PRIu64 ": frame holds %llu bytes, header says %u\n",
					 frames, cs, raw_len);
				 ok = false;
				 break;
			 }
		 }
		 if (raw_len > raw_cap) {
			 uint8_t *nr = realloc(rawb, raw_len);

			 if (!nr) { fprintf(stderr, "oom raw buf\n"); ok = false; break; }
			 rawb = nr; raw_cap = raw_len;
		 }
		 if (vmlog_crc32(comp, comp_len) != crc_hdr)
			 fprintf(stderr, "warn: frame %" PRIu64 " crc mismatch (continuing)\n", frames);

		 if (method == VMLOG_ZFRAME_METHOD_STORED) {
			 if (comp_len != raw_len) {
				 fprintf(stderr, "stored frame comp_len(%u)!=raw_len(%u)\n",
					 comp_len, raw_len);
				 ok = false;
				 break;
			 }
			 memcpy(rawb, comp, raw_len);
		 } else if (method == VMLOG_ZFRAME_METHOD_ZSTD) {
			 size_t d = ZSTD_decompress(rawb, raw_len, comp, comp_len);

			 if (ZSTD_isError(d) || d != raw_len) {
				 fprintf(stderr, "zstd decode failed frame %" PRIu64 ": %s (got %zu want %u)\n",
					 frames, ZSTD_isError(d) ? ZSTD_getErrorName(d) : "size",
					 d, raw_len);
				 ok = false;
				 break;
			 }
		 } else {
			 fprintf(stderr, "unknown frame method %u at frame %" PRIu64 "\n",
				 method, frames);
			 ok = false;
			 break;
		 }

		 for (off = 0; off < raw_len; off += (uint32_t)SLOT_SIZE) {
			 const uint8_t *raw = rawb + off;

			 if (raw_slot_is_zero(raw))
				 continue;
			 if (g_streaming ? !stream_feed(raw, file_index, gslot)
					 : !slot_vec_push(sv, raw, file_index, gslot, gslot, 0)) {
				 fprintf(stderr, "out of memory while reading compressed slots\n");
				 ok = false;
				 break;
			 }
			 gslot++;
		 }
		 if (!ok)
			 break;
		 frames++;
	 }

	 free(comp);
	 free(rawb);
	 g_stats.files_seen++;
	 g_stats.slots_seen += gslot;
	 return ok;
 }

 static bool read_slots_from_file(slot_vec_t *sv, const char *path, unsigned file_index)
 {
	 FILE *fp;
	 uint64_t size, nslots, written_slots, j;
	 uint8_t meta[DISK_META_SIZE];
	 uint8_t raw[SLOT_SIZE];
	 struct disk_meta_info mi;
 
	 fp = fopen(path, "rb");
	 if (!fp) {
		 fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		 return false;
	 }
 
	 if (!file_size_of(fp, &size)) {
		 fprintf(stderr, "stat %s: %s\n", path, strerror(errno));
		 fclose(fp);
		 return false;
	 }
 
	 if (size < DISK_META_SIZE) {
		 fprintf(stderr, "%s: file too small for VMLog disk metadata: size=%" PRIu64 "\n",
				 path, size);
		 fclose(fp);
		 return false;
	 }
 
	 if (fread(meta, 1, sizeof(meta), fp) != sizeof(meta)) {
		 fprintf(stderr, "read metadata %s: %s\n", path, ferror(fp) ? strerror(errno) : "short read");
		 fclose(fp);
		 return false;
	 }

	 /*
	  * Format discrimination (see VMLog compressed on-disk container ABI):
	  * if the first 8 bytes are the zstd-container magic, decode frames;
	  * otherwise fall through to the legacy raw [meta][slots] path.
	  */
	 if (memcmp(meta, VMLOG_ZSTD_FILE_MAGIC, VMLOG_ZSTD_FILE_MAGIC_SIZE) == 0) {
		 bool r;

		 g_streaming = g_stream_allowed;
		 r = read_slots_compressed(sv, fp, file_index);

		 fclose(fp);
		 return r;
	 }

	 written_slots = read_le64(meta);
	 nslots = (size - DISK_META_SIZE) / SLOT_SIZE;
 
	 if (written_slots > nslots) {
		 fprintf(stderr, "%s: written_slots=%" PRIu64 " exceeds file capacity=%" PRIu64 "\n",
				 path, written_slots, nslots);
		 fclose(fp);
		 return false;
	 }
 
	 memset(&mi, 0, sizeof(mi));
	 mi.path = path;
	 mi.file_size = size;
	 mi.written_slots = written_slots;

	 if (!slot_vec_reserve_exact(sv, sv->n + written_slots)) {
		 fprintf(stderr, "out of memory: %" PRIu64 " slots do not fit\n", written_slots);
		 fclose(fp);
		 return false;
	 }

	 for (j = 0; j < written_slots; j++) {
		 uint64_t off = DISK_META_SIZE + j * SLOT_SIZE;
 
		 if (fseeko(fp, (off_t)off, SEEK_SET) < 0) {
			 fprintf(stderr, "seek %s slot=%" PRIu64 ": %s\n", path, j, strerror(errno));
			 fclose(fp);
			 return false;
		 }
 
		 if (fread(raw, 1, sizeof(raw), fp) != sizeof(raw)) {
			 fprintf(stderr, "short read %s slot=%" PRIu64 "\n", path, j);
			 fclose(fp);
			 return false;
		 }
 
		 if (raw_slot_is_zero(raw)) {
			 mi.zero_skipped++;
			 continue;
		 }
 
		 if (!slot_vec_push(sv, raw, file_index, (uint32_t)j, (uint32_t)j, (uint32_t)written_slots)) {
			 fprintf(stderr, "out of memory while reading %s\n", path);
			 fclose(fp);
			 return false;
		 }
		 mi.pushed++;
	 }
 
	 fclose(fp);
	 g_stats.files_seen++;
	 g_stats.slots_seen += mi.pushed;
 
	 return true;
 }
 
 /* ============================================================
  * 5. Layout enum/spec table / validation
  * ============================================================ */
 
 struct layout_spec {
	 uint8_t record_id;
	 const char *name;
	 enum layout_kind layout;
	 uint8_t nargs;
	 uint8_t nstr;
	 uint8_t ndata;
	 bool is_exec;
	 bool is_extension;
 };

 #define SPEC(ID, NAME, LAYOUT, NARGS, NSTR, NDATA, EXEC, EXT) \
	 [ID] = { ID, NAME, LAYOUT, NARGS, NSTR, NDATA, EXEC, EXT }
 
 static const struct layout_spec layout_specs[VMLOG_REC_MAX] = {
	 SPEC(FORK_EN_fork, "fork_enter", L_A0, 0, 0, 0, false, false),
	 SPEC(FORK_EN_vfork, "vfork_enter", L_A0, 0, 0, 0, false, false),
	 SPEC(PIPE_EX_ID_EXT_pipe, "pipe", L_A1, 1, 0, 0, false, true),
	 SPEC(PIPE_EX_ID_EXT_pipe2, "pipe2", L_A1, 1, 0, 0, false, true),
	 SPEC(SOCKPAIR_EX_ID_EXT_socketpair, "socketpair", L_A1, 1, 0, 0, false, true),
	 SPEC(KILL_EX_kill, "kill_exit", L_A1, 1, 0, 0, false, false),
	 SPEC(KILL_EX_tkill, "tkill_exit", L_A1, 1, 0, 0, false, false),
	 SPEC(KILL_EX_tgkill, "tgkill_exit", L_A1, 1, 0, 0, false, false),
	 SPEC(PTRACE_EX_ptrace, "ptrace_exit", L_A1, 1, 0, 0, false, false),
	 SPEC(CLONE_EN_clone, "clone_enter", L_A1, 1, 0, 0, false, false),
	 SPEC(CLONE_EN_clone3, "clone3_enter", L_A1, 1, 0, 0, false, false),
	 SPEC(EXIT_EN_exit, "exit", L_A1, 1, 0, 0, false, false),
	 SPEC(EXITGRP_EN_exit_group, "exit_group", L_A1, 1, 0, 0, false, false),
	 SPEC(DUP_EX_ID_EXT_dup, "dup", L_A2, 2, 0, 0, false, true),
	 SPEC(DUP2_EX_ID_EXT_dup2, "dup2", L_A2, 2, 0, 0, false, true),
	 SPEC(DUP2_EX_ID_EXT_dup3, "dup3", L_A2, 2, 0, 0, false, true),
	 SPEC(DUP_EX_ID_EXT_fcntl, "fcntl_dup", L_A2, 2, 0, 0, false, true),
	 SPEC(KILL_EN_kill, "kill_enter", L_A2, 2, 0, 0, false, false),
	 SPEC(KILL_EN_tkill, "tkill_enter", L_A2, 2, 0, 0, false, false),
	 SPEC(KILL_EN_tgkill, "tgkill_enter", L_A2, 2, 0, 0, false, false),
	 SPEC(PTRACE_EN_ptrace, "ptrace_enter", L_A2, 2, 0, 0, false, false),
	 SPEC(FTRUNC_EX_ftruncate, "ftruncate", L_A3, 3, 0, 0, false, false),
	 SPEC(CLOSE_EN_close, "close", L_A1, 1, 0, 0, false, false),
	 SPEC(READ_EX_read, "read", L_A3, 3, 0, 0, false, false),
	 SPEC(READ_EX_readv, "readv", L_A3, 3, 0, 0, false, false),
	 SPEC(READ_EX_recvmsg, "recvmsg", L_A3, 3, 0, 0, false, false),
	 SPEC(READ_EX_recvmmsg, "recvmmsg", L_A3, 3, 0, 0, false, false),
	 SPEC(READ_EX_pread64, "pread64", L_A3, 3, 0, 0, false, false),
	 SPEC(READ_EX_preadv, "preadv", L_A3, 3, 0, 0, false, false),
	 SPEC(READ_EX_preadv2, "preadv2", L_A3, 3, 0, 0, false, false),
	 SPEC(WRITE_EX_write, "write", L_A3, 3, 0, 0, false, false),
	 SPEC(WRITE_EX_writev, "writev", L_A3, 3, 0, 0, false, false),
	 SPEC(WRITE_EX_pwrite64, "pwrite64", L_A3, 3, 0, 0, false, false),
	 SPEC(WRITE_EX_pwritev, "pwritev", L_A3, 3, 0, 0, false, false),
	 SPEC(WRITE_EX_pwritev2, "pwritev2", L_A3, 3, 0, 0, false, false),
	 SPEC(WRITE_EX_sendmsg, "sendmsg", L_A3, 3, 0, 0, false, false),
	 SPEC(WRITE_EX_sendmmsg, "sendmmsg", L_A3, 3, 0, 0, false, false),
	 SPEC(VMSPLICE_EX_vmsplice, "vmsplice", L_A3, 3, 0, 0, false, false),
	 SPEC(FCHMOD_EX_fchmod, "fchmod", L_A3, 3, 0, 0, false, false),
	 SPEC(FCHDIR_EX_fchdir, "fchdir", L_A3, 3, 0, 0, false, false),
	 SPEC(FORK_EX_fork, "fork_exit", L_A3, 3, 0, 0, false, false),
	 SPEC(FORK_EX_vfork, "vfork_exit", L_A3, 3, 0, 0, false, false),
	 SPEC(CLONE_EX_clone, "clone_exit", L_A3, 3, 0, 0, false, false),
	 SPEC(CLONE_EX_clone3, "clone3_exit", L_A3, 3, 0, 0, false, false),
	 SPEC(EXECVE_EX_execve, "execve_exit", L_A3, 3, 0, 0, false, false),
	 SPEC(EXECVE_EX_execveat, "execveat_exit", L_A3, 3, 0, 0, false, false),
	 SPEC(MPROTECT_EX_mprotect, "mprotect", L_A3, 3, 0, 0, false, false),
	 SPEC(XFER_EX_sendfile64, "sendfile64", L_A5, 5, 0, 0, false, false),
	 SPEC(XFER_EX_copy_file_range, "copy_file_range", L_A5, 5, 0, 0, false, false),
	 SPEC(XFER_EX_splice, "splice", L_A5, 5, 0, 0, false, false),
	 SPEC(XFER_EX_tee, "tee", L_A5, 5, 0, 0, false, false),
	 SPEC(FCHOWN_EX_fchown, "fchown", L_A4, 4, 0, 0, false, false),
	 SPEC(SETUID_EX_setuid, "setuid", L_A2, 2, 0, 0, false, false),
	 SPEC(SETUID_EX_setreuid, "setreuid", L_A3, 3, 0, 0, false, false),
	 SPEC(SETUID_EX_setresuid, "setresuid", L_A4, 4, 0, 0, false, false),
	 SPEC(SETGID_EX_setgid, "setgid", L_A2, 2, 0, 0, false, false),
	 SPEC(SETGID_EX_setregid, "setregid", L_A3, 3, 0, 0, false, false),
	 SPEC(SETGID_EX_setresgid, "setresgid", L_A4, 4, 0, 0, false, false),
	 SPEC(MMAP_EX_mmap, "mmap", L_A5, 5, 0, 0, false, false),
	 SPEC(INITMOD_EX_init_module, "init_module", L_A1S1, 1, 1, 0, false, false),
	 SPEC(RMDIR_EX_rmdir, "rmdir", L_A1S1, 1, 1, 0, false, false),
	 SPEC(CHDIR_EX_chdir, "chdir", L_A1S1, 1, 1, 0, false, false),
	 SPEC(TRUNC_EX_truncate, "truncate", L_A2S1, 2, 1, 0, false, false),
	 SPEC(UMOUNT_EX_umount, "umount", L_A2S1, 2, 1, 0, false, false),
	 SPEC(UNLINK_EX_unlink, "unlink", L_A1S1, 1, 1, 0, false, false),
	 SPEC(UNLINK_EX_unlinkat, "unlinkat", L_A3S1, 3, 1, 0, false, false),
	 SPEC(MKDIR_EX_mkdir, "mkdir", L_A2S1, 2, 1, 0, false, false),
	 SPEC(MKDIR_EX_mkdirat, "mkdirat", L_A3S1, 3, 1, 0, false, false),
	 SPEC(FINITMOD_EX_finit_module, "finit_module", L_A4S1, 4, 1, 0, false, false),
	 SPEC(CHMOD_EX_chmod, "chmod", L_A2S1, 2, 1, 0, false, false),
	 SPEC(CHMOD_EX_fchmodat, "fchmodat", L_A4S1, 4, 1, 0, false, false),
	 SPEC(MKNOD_EX_mknod, "mknod", L_A2S1, 2, 1, 0, false, false),
	 SPEC(MKNOD_EX_mknodat, "mknodat", L_A4S1, 4, 1, 0, false, false),
	 SPEC(OPEN_EX_open, "open", L_A3S1, 3, 1, 0, false, false),
	 SPEC(OPEN_EX_openat, "openat", L_A5S1, 5, 1, 0, false, false),
	 SPEC(OPEN_EX_creat, "creat", L_A3S1, 3, 1, 0, false, false),
	 SPEC(CHOWN_EX_chown, "chown", L_A3S1, 3, 1, 0, false, false),
	 SPEC(CHOWN_EX_lchown, "lchown", L_A3S1, 3, 1, 0, false, false),
	 SPEC(CHOWN_EX_fchownat, "fchownat", L_A5S1, 5, 1, 0, false, false),
	 SPEC(SYMLINK_EX_symlink, "symlink", L_A1S2, 1, 2, 0, false, false),
	 SPEC(SYMLINK_EX_symlinkat, "symlinkat", L_A3S2, 3, 2, 0, false, false),
	 SPEC(LINK_EX_link, "link", L_A1S2, 1, 2, 0, false, false),
	 SPEC(LINK_EX_linkat, "linkat", L_A5S2, 5, 2, 0, false, false),
	 SPEC(RENAME_EX_rename, "rename", L_A1S2, 1, 2, 0, false, false),
	 SPEC(RENAME_EX_renameat, "renameat", L_A5S2, 5, 2, 0, false, false),
	 SPEC(RENAME_EX_renameat2, "renameat2", L_A5S2, 5, 2, 0, false, false),
	 SPEC(MOUNT_EX_mount, "mount", L_A2S3, 2, 3, 0, false, false),
	 SPEC(BIND_EX_bind, "bind", L_A2D1, 2, 0, 1, false, false),
	 SPEC(SENDTO_EX_sendto, "sendto", L_A3D1, 3, 0, 1, false, false),
	 SPEC(ACCEPT_EX_accept, "accept", L_A3D1, 3, 0, 1, false, false),
	 SPEC(ACCEPT_EX_accept4, "accept4", L_A3D1, 3, 0, 1, false, false),
	 SPEC(CONNECT_EX_connect, "connect", L_A3D1, 3, 0, 1, false, false),
	 SPEC(GETPEER_EX_getpeername, "getpeername", L_A2D1, 2, 0, 1, false, false),
	 SPEC(RECVFROM_EX_recvfrom, "recvfrom", L_A3D1, 3, 0, 1, false, false),
	 SPEC(EXECVE_EN_execve, "execve_enter", L_C1S1SA16, 0, 1, 0, true, false),
	 SPEC(EXECVE_EN_execveat, "execveat_enter", L_A3C1S1SA16, 3, 1, 0, true, false),
	 /* --- kernel-internal fentry hooks (numeric-only) --- */
	 /* KFILE 96-102: file-system operations */
	 SPEC(KFILE_EX_vfs_mkdir,        "kfile_vfs_mkdir",       L_A2, 2, 0, 0, false, false),
	 SPEC(KFILE_EX_vfs_create,       "kfile_vfs_create",      L_A2, 2, 0, 0, false, false),
	 SPEC(KFILE_EX_filp_open,        "kfile_filp_open",       L_A2, 2, 0, 0, false, false),
	 SPEC(KFILE_EX___kernel_write,   "kfile___kernel_write_iter",  L_A3, 3, 0, 0, false, false),
	 SPEC(KFILE_EX___kernel_read,    "kfile___kernel_read",   L_A3, 3, 0, 0, false, false),
	 SPEC(KFILE_EX_vfs_unlink,       "kfile_vfs_unlink",      L_A1, 1, 0, 0, false, false),
	 SPEC(KFILE_EX_vfs_rmdir,        "kfile_vfs_rmdir",       L_A1, 1, 0, 0, false, false),
	 /* KNET 103-106: network operations */
	 SPEC(KNET_EX_sock_create_kern,  "knet_sock_create_kern", L_A3, 3, 0, 0, false, false),
	 SPEC(KNET_EX_kernel_bind,       "knet_kernel_bind",      L_A2, 2, 0, 0, false, false),
	 SPEC(KNET_EX_kernel_connect,    "knet_kernel_connect",   L_A2, 2, 0, 0, false, false),
	 SPEC(KNET_EX_kernel_sendmsg,    "knet_kernel_sendmsg",   L_A2, 2, 0, 0, false, false),
	 SPEC(KFILE_EX_pagecache_write, "kfile_pagecache_write", L_A3, 3, 0, 0, false, false),
	 SPEC(KFILE_EX_dio_write,       "kfile_dio_write",       L_A3, 3, 0, 0, false, false),
 };
 
 #undef SPEC
 
 #define VMLOG_LAYOUT_COUNT ((unsigned)L_A3C1S1SA16 + 1U)

struct layout_check_result {
	unsigned covered;
	unsigned holes;
	unsigned bad_id;
	unsigned bad_layout;
	unsigned exec_count;
	unsigned extension_count;
	unsigned hist_sum;
	unsigned hist[VMLOG_LAYOUT_COUNT];
};

static void compute_layout_check_result(struct layout_check_result *r)
{
	unsigned i;

	memset(r, 0, sizeof(*r));

	for (i = 0; i < VMLOG_REC_MAX; i++) {
		const struct layout_spec *s = &layout_specs[i];

		if (!s->name) {
			r->holes++;
			continue;
		}

		r->covered++;

		if (s->record_id != i)
			r->bad_id++;

		if ((unsigned)s->layout >= VMLOG_LAYOUT_COUNT) {
			r->bad_layout++;
			continue;
		}

		r->hist[s->layout]++;
		r->hist_sum++;

		if (s->is_exec)
			r->exec_count++;
		if (s->is_extension)
			r->extension_count++;
	}
}

static bool validate_layout_table(void)
{
	struct layout_check_result r;

	if (ARRAY_SIZE(layout_specs) != VMLOG_REC_MAX)
		return false;

	compute_layout_check_result(&r);

	return r.covered == VMLOG_REC_MAX &&
	       r.holes == 0 &&
	       r.bad_id == 0 &&
	       r.bad_layout == 0 &&
	       r.hist_sum == r.covered;
}

 
 /* ============================================================
  * 6. Base decoder
  * ============================================================ */
 
 struct decoded_record {
	 bool valid;
	 bool malformed;
	 bool missing_body;
	 bool repaired;
	 bool truncated;
 
	 const struct layout_spec *spec;
	 uint8_t record_id;
	 bool body_flag;
	 uint64_t ts;
	 uint8_t width_desc;
	 uint8_t vcpu;
	 uint64_t seq56;
	 uint64_t slot_index;
 
	 uint64_t pidtid_raw;
	 uint32_t pid;
	 uint32_t tid;
 
	 int64_t a[5];
	 bool a_have[5];
 
	 uint8_t argc;
 
	 char *s[3];
	 bool s_have[3];
	 bool s_trunc[3];
 
	 uint8_t d[MAX_DATA_LEN];
	 size_t d_len;
	 bool d_have;
	 bool d_trunc;
 
	 uint8_t envc;
	 /* argv and env, allocated only for an exec record that carries them:
	  * the arrays are 5 KB, and every record used to carry them. */
	 struct exec_strings *ex;
 };

 struct exec_strings {
	 char *argv[EXEC_ARGC_MAX];
	 bool argv_have[EXEC_ARGC_MAX];
	 bool argv_trunc[EXEC_ARGC_MAX];
	 char *env[EXEC_ENVC_MAX];
	 bool env_have[EXEC_ENVC_MAX];
	 bool env_trunc[EXEC_ENVC_MAX];
 };

 /* Free the strings a record owns, keeping the fields the summary counts. */
 static void decoded_record_drop_strings(struct decoded_record *r)
 {
	 unsigned i;

	 for (i = 0; i < 3; i++) {
		 free(r->s[i]);
		 r->s[i] = NULL;
	 }
	 if (r->ex) {
		 for (i = 0; i < EXEC_ARGC_MAX; i++)
			 free(r->ex->argv[i]);
		 for (i = 0; i < EXEC_ENVC_MAX; i++)
			 free(r->ex->env[i]);
		 free(r->ex);
		 r->ex = NULL;
	 }
 }

 static void decoded_record_free(struct decoded_record *r)
 {
	 decoded_record_drop_strings(r);
	 memset(r, 0, sizeof(*r));
 }
 
 static void decode_pidtid(struct decoded_record *r)
 {
	 uint32_t hi = (uint32_t)(r->pidtid_raw >> 32);
	 uint32_t lo = (uint32_t)r->pidtid_raw;
 
	 if (hi) {
		 r->pid = hi;
		 r->tid = lo;
	 } else {
		 r->pid = lo;
		 r->tid = lo;
	 }
 }
 
 static bool parse_base_inline_s(struct cursor *c, struct decoded_record *r, unsigned idx)
 {
	 uint8_t len;
	 const uint8_t *bytes;
 
	 if (idx >= 3)
		 return false;
	 if (!cursor_read_u8(c, &len))
		 return false;
	 if (!cursor_read_bytes(c, &bytes, len))
		 return false;
 
	 r->s[idx] = string_from_wire_bytes(bytes, len);
	 if (!r->s[idx])
		 return false;
	 r->s_have[idx] = true;
	 return true;
 }
 
 static bool parse_base_inline_d(struct cursor *c, struct decoded_record *r)
 {
	 uint8_t len;
	 const uint8_t *bytes;
	 size_t n;
 
	 if (!cursor_read_u8(c, &len))
		 return false;
	 if (!cursor_read_bytes(c, &bytes, len))
		 return false;
 
	 n = len;
	 if (n > MAX_DATA_LEN) {
		 n = MAX_DATA_LEN;
		 r->d_trunc = true;
	 }
	 if (n)
		 memcpy(r->d, bytes, n);
	 r->d_len = n;
	 r->d_have = true;
	 return true;
 }
 
 static bool parse_var_arg(struct cursor *c, struct decoded_record *r, unsigned aidx)
 {
	 int64_t v;
 
	 if (aidx >= 5)
		 return false;
	 if (!cursor_read_iwidth(c, width_code_at(r->width_desc, aidx + 1U), &v))
		 return false;
	 r->a[aidx] = v;
	 r->a_have[aidx] = true;
	 return true;
 }
 
 static bool parse_fixed_arg(struct cursor *c, struct decoded_record *r, unsigned aidx)
 {
	 int64_t v;
 
	 if (aidx >= 5)
		 return false;
	 if (!cursor_read_fixed64(c, &v))
		 return false;
	 r->a[aidx] = v;
	 r->a_have[aidx] = true;
	 return true;
 }
 
 static bool parse_pidtid_field(struct cursor *c, struct decoded_record *r)
 {
	 int64_t v;
 
	 if (!cursor_read_iwidth(c, width_code_at(r->width_desc, 0), &v))
		 return false;
	 r->pidtid_raw = (uint64_t)v;
	 decode_pidtid(r);
	 return true;
 }
 
 static bool parse_base_slot(const slot_t *s, struct decoded_record *r)
 {
	 const uint8_t *b = s->bpf;
	 struct cursor c;
	 uint8_t meta;
	 uint8_t rec_id;
	 unsigned i;
 
	 memset(r, 0, sizeof(*r));
 
	 meta = b[BASE_OFF_META];
	 rec_id = meta & RECORD_ID_MASK;
 
	 if (rec_id >= VMLOG_REC_MAX)
		 return false;
 
	 r->spec = &layout_specs[rec_id];
	 if (!r->spec->name)
		 return false;
 
	 r->valid = true;
	 r->record_id = rec_id;
	 r->body_flag = (meta & BODY_FLAG) != 0;
	 r->ts = read_le64(b + BASE_OFF_TS);
	 if (r->ts < g_ts0)
		 g_ts0 = r->ts;
	 r->width_desc = b[BASE_OFF_WIDTH_DESC];
	 r->vcpu = s->vcpu;
	 r->seq56 = s->seq56;
	 r->slot_index = s->global_index;
 
	 c.p = b + BASE_OFF_PAYLOAD;
	 c.len = BASE_PAYLOAD_CAP;
	 c.off = 0;
 
	 if (!parse_pidtid_field(&c, r))
		 goto malformed;
 
	 if (r->spec->is_exec) {
		 if (r->spec->layout == L_A3C1S1SA16) {
			 for (i = 0; i < 3; i++) {
				 if (!parse_var_arg(&c, r, i))
					 goto malformed;
			 }
		 }
 
		 if (!cursor_read_u8(&c, &r->argc))
			 goto malformed;
		 if (!cursor_read_u8(&c, &r->envc))
			 goto malformed;

		 /* argc/envc are 1-byte fields (0..255); argv/env arrays are sized
		  * EXEC_ARGC_MAX/EXEC_ENVC_MAX (256), so every value fits. */

		 if (!r->body_flag)
			 r->malformed = true;
 
		 return true;
	 }
 
	 for (i = 0; i < r->spec->nargs && i < 3; i++) {
		 if (!parse_var_arg(&c, r, i))
			 goto malformed;
	 }
 
	 if (r->spec->nargs == 4) {
		 if (!r->body_flag || (BASE_PAYLOAD_CAP - c.off) >= 8U) {
			 if (!parse_fixed_arg(&c, r, 3))
				 goto malformed;
		 }
	 } else if (r->spec->nargs == 5) {
		 if (!r->body_flag) {
			 if (!parse_fixed_arg(&c, r, 3) ||
				 !parse_fixed_arg(&c, r, 4))
				 goto malformed;
		 } else if ((BASE_PAYLOAD_CAP - c.off) >= 16U) {
			 if (!parse_fixed_arg(&c, r, 3) ||
				 !parse_fixed_arg(&c, r, 4))
				 goto malformed;
		 } else if ((BASE_PAYLOAD_CAP - c.off) >= 8U) {
			 if (!parse_fixed_arg(&c, r, 3))
				 goto malformed;
		 }
	 }
 
	 if (!r->body_flag) {
		 for (i = 0; i < r->spec->nstr; i++) {
			 if (!parse_base_inline_s(&c, r, i))
				 goto malformed;
		 }
 
		 for (i = 0; i < r->spec->ndata; i++) {
			 if (!parse_base_inline_d(&c, r))
				 goto malformed;
		 }
	 }
 
	 return true;
 
 malformed:
	 r->valid = true;
	 r->malformed = true;
	 return true;
 }
 
 /* ============================================================
  * 7. Body candidate decoder
  * ============================================================ */
 
 struct body_info {
	 uint32_t owner_tid;
	 uint8_t type;
	 uint16_t body_idx;          /* 11-bit chunk sequence within the stream */
	 bool end;
	 bool trunc;
	 const uint8_t *payload;
 };

 static bool decode_body_candidate(const slot_t *s, struct body_info *bi)
 {
	 const uint8_t *b = s->bpf;
	 uint8_t meta = b[BODY_OFF_META];

	 if ((meta & BODY_MAGIC) == 0)
		 return false;

	 bi->owner_tid = read_le32(b + BODY_OFF_OWNER_TID);
	 bi->type = (uint8_t)((meta & BODY_TYPE_MASK) >> BODY_TYPE_SHIFT);
	 bi->body_idx = (uint16_t)(((uint16_t)(meta & BODY_IDX_HI_MASK) << 8) |
				   b[BODY_OFF_IDXLO]);
	 bi->end = (meta & BODY_END) != 0;
	 bi->trunc = (meta & BODY_TRUNC) != 0;
	 bi->payload = b + BODY_OFF_PAYLOAD;
	 return true;
 }

 struct stream_ctx {
	 slot_t **stream;
	 size_t stream_len;
	 size_t base_pos;
	 size_t next_pos;
	 uint64_t anchor_seq56;
	 uint8_t base_vcpu;
	 uint32_t base_tid;
	 uint8_t record_id;
	 bool repaired_seen;
 };

 /* v2: one stream per body_type per record; body_id removed. Expected body is
  * just (type, next chunk idx). */
 struct expected_body {
	 uint8_t type;
	 uint16_t next_idx;
 };

 static bool seq56_after(uint64_t a, uint64_t b)
 {
	 return a > b;
 }

 static bool body_matches_expected(const slot_t *s, const struct stream_ctx *ctx,
								   const struct expected_body *e,
								   struct body_info *bi)
 {
	 if (s->consumed)
		 return false;
	 if (s->vcpu != ctx->base_vcpu)
		 return false;
	 if (!seq56_after(s->seq56, ctx->anchor_seq56))
		 return false;
	 if (!decode_body_candidate(s, bi))
		 return false;
	 if (bi->owner_tid != ctx->base_tid)
		 return false;
	 if (bi->type != e->type)
		 return false;
	 if (bi->body_idx != e->next_idx)
		 return false;
	 return true;
 }

 #define BODY_SCAN_WINDOW 65536U

 static bool find_expected_body(struct stream_ctx *ctx,
								const struct expected_body *e,
								size_t *slot_pos_out,
								struct body_info *bi_out,
								bool *repaired_out)
 {
	 struct body_info bi;
	 size_t i, limit;

	 *repaired_out = false;

	 if (ctx->next_pos < ctx->stream_len &&
		 body_matches_expected(ctx->stream[ctx->next_pos], ctx, e, &bi)) {
		 *slot_pos_out = ctx->next_pos;
		 *bi_out = bi;
		 return true;
	 }

	 /* Out-of-place search, bounded: a record's bodies follow its base on
	  * the same vCPU. Searching to the end of the stream for every body
	  * that is missing made a damaged log quadratic. */
	 limit = ctx->stream_len;
	 if (limit - ctx->next_pos > BODY_SCAN_WINDOW)
		 limit = ctx->next_pos + BODY_SCAN_WINDOW;
	 for (i = ctx->base_pos + 1U; i < limit; i++) {
		 if (i == ctx->next_pos)
			 continue;
		 if (!body_matches_expected(ctx->stream[i], ctx, e, &bi))
			 continue;
		 *slot_pos_out = i;
		 *bi_out = bi;
		 *repaired_out = true;
		 return true;
	 }
	 return false;
 }

 static void accept_body_slot(struct stream_ctx *ctx, size_t pos, bool repaired)
 {
	 slot_t *s = ctx->stream[pos];

	 s->consumed = true;
	 ctx->anchor_seq56 = s->seq56;
	 if (pos >= ctx->next_pos)
		 ctx->next_pos = pos + 1U;
	 g_stats.body_consumed++;
	 if (repaired)
		 ctx->repaired_seen = true;
 }

 static bool expect_one_body(struct stream_ctx *ctx, const struct expected_body *e,
							 struct body_info *bi)
 {
	 size_t pos;
	 bool repaired;

	 if (!find_expected_body(ctx, e, &pos, bi, &repaired))
		 return false;
	 accept_body_slot(ctx, pos, repaired);
	 return true;
 }

 static struct expected_body make_expected(uint8_t type, uint16_t idx)
 {
	 struct expected_body e;

	 e.type = type;
	 e.next_idx = idx;
	 return e;
 }

 /* Shared scratch for one collected body stream (~68 KB). Single-threaded parser;
  * each stream is fully consumed (split into strings / copied) before the next. */
 static uint8_t g_stream_buf[S_TEXT_BUF_MAX + 1U];

 /* Concatenate every chunk of one body_type stream (idx 0,1,2...until END) into
  * buf. Returns false only if the first chunk is missing. */
 static bool collect_body_stream(struct stream_ctx *ctx, uint8_t type,
								 uint8_t *buf, size_t bufmax,
								 size_t *outlen, bool *trunc_out)
 {
	 struct expected_body e = make_expected(type, 0);
	 struct body_info bi;
	 size_t used = 0;

	 *trunc_out = false;
	 if (!expect_one_body(ctx, &e, &bi))
		 return false;

	 for (;;) {
		 size_t ncopy = BODY_PAYLOAD_SIZE;

		 if (used + ncopy > bufmax) {
			 ncopy = bufmax - used;
			 *trunc_out = true;
		 }
		 if (ncopy)
			 memcpy(buf + used, bi.payload, ncopy);
		 used += ncopy;
		 if (bi.trunc)
			 *trunc_out = true;
		 if (bi.end)
			 break;
		 if (e.next_idx >= BODY_IDX_MAX) {
			 *trunc_out = true;
			 break;
		 }
		 e.next_idx++;
		 if (!expect_one_body(ctx, &e, &bi))
			 break;   /* stream ended without END; keep what we have */
	 }
	 *outlen = used;
	 return true;
 }

 static bool decode_a_body(struct stream_ctx *ctx, struct decoded_record *r,
						   unsigned first_a_idx, unsigned nvals)
 {
	 struct expected_body e = make_expected(BODY_TYPE_A, 0);
	 struct body_info bi;
	 unsigned i;

	 if (!expect_one_body(ctx, &e, &bi))
		 return false;
	 if (!bi.end)
		 r->malformed = true;

	 for (i = 0; i < nvals; i++) {
		 if ((i + 1U) * 8U > BODY_PAYLOAD_SIZE || first_a_idx + i >= 5)
			 return false;
		 r->a[first_a_idx + i] = (int64_t)read_le64(bi.payload + i * 8U);
		 r->a_have[first_a_idx + i] = true;
	 }
	 return true;
 }

 static bool fill_a_spill_if_needed(struct stream_ctx *ctx, struct decoded_record *r)
 {
	 const struct layout_spec *s = r->spec;

	 if (!r->body_flag)
		 return true;
	 if (s->nargs == 4 && !r->a_have[3])
		 return decode_a_body(ctx, r, 3, 1);
	 if (s->nargs == 5) {
		 if (r->a_have[3] && !r->a_have[4])
			 return decode_a_body(ctx, r, 4, 1);
		 if (!r->a_have[3] && !r->a_have[4])
			 return decode_a_body(ctx, r, 3, 2);
	 }
	 return true;
 }

 /* Split a NUL-delimited stream into up to nwant fields (paths / argv). */
 static bool split_nul_stream(const uint8_t *buf, size_t len, bool trunc,
							  char **out, bool *have, bool *out_trunc,
							  unsigned nwant)
 {
	 size_t off = 0;
	 unsigned i;

	 for (i = 0; i < nwant; i++) {
		 size_t start = off;
		 size_t flen;

		 while (off < len && buf[off] != 0)
			 off++;
		 flen = off - start;
		 free(out[i]);
		 out[i] = string_from_captured_stream(buf + start, flen);
		 if (!out[i])
			 return false;
		 have[i] = true;
		 if (trunc && off >= len && out_trunc)
			 out_trunc[i] = true;
		 if (off < len)
			 off++;   /* skip the NUL separator */
	 }
	 return true;
 }

 static bool fill_s_bodies(struct stream_ctx *ctx, struct decoded_record *r)
 {
	 size_t len;
	 bool tr;

	 if (!r->body_flag || r->spec->nstr == 0 || r->spec->is_exec)
		 return true;
	 if (!collect_body_stream(ctx, BODY_TYPE_S, g_stream_buf,
							  sizeof(g_stream_buf), &len, &tr))
		 return false;
	 if (tr)
		 r->truncated = true;
	 return split_nul_stream(g_stream_buf, len, tr, r->s, r->s_have,
							 r->s_trunc, r->spec->nstr);
 }

 static bool fill_d_body(struct stream_ctx *ctx, struct decoded_record *r)
 {
	 size_t len, dlen;
	 bool tr;

	 if (!r->body_flag || r->spec->ndata == 0)
		 return true;
	 if (!collect_body_stream(ctx, BODY_TYPE_D, g_stream_buf,
							  sizeof(g_stream_buf), &len, &tr))
		 return false;
	 if (len < 1) {
		 r->d_len = 0;
		 r->d_have = true;
		 return true;
	 }
	 dlen = g_stream_buf[0];        /* 1-byte length prefix */
	 if (dlen > MAX_DATA_LEN) {
		 dlen = MAX_DATA_LEN;
		 tr = true;
	 }
	 if (dlen + 1U > len)
		 dlen = (len > 1) ? len - 1U : 0;
	 if (dlen)
		 memcpy(r->d, g_stream_buf + 1, dlen);
	 r->d_len = dlen;
	 r->d_have = true;
	 if (tr) {
		 r->d_trunc = true;
		 r->truncated = true;
	 }
	 return true;
 }

 static bool fill_exec_path_body(struct stream_ctx *ctx, struct decoded_record *r)
 {
	 size_t len;
	 bool tr;

	 if (!r->spec->is_exec || !r->body_flag)
		 return true;
	 if (!collect_body_stream(ctx, BODY_TYPE_S, g_stream_buf,
							  sizeof(g_stream_buf), &len, &tr))
		 return false;
	 if (tr)
		 r->truncated = true;
	 /* exec filename is the single S field -> r->s[0] */
	 return split_nul_stream(g_stream_buf, len, tr, r->s, r->s_have,
							 r->s_trunc, 1);
 }

 /* Split one NUL-delimited SA sub-run into out[0..nwant); advances *off past
  * each field's terminating NUL. SA stream = argv[argc] ++ env[envc]. */
 static bool split_sa_run(const uint8_t *buf, size_t len, bool trunc, size_t *off,
						  char **out, bool *have, bool *out_trunc, unsigned nwant)
 {
	 unsigned i;

	 for (i = 0; i < nwant; i++) {
		 size_t start = *off, flen;

		 while (*off < len && buf[*off] != 0)
			 (*off)++;
		 flen = *off - start;
		 free(out[i]);
		 out[i] = string_from_captured_stream(buf + start, flen);
		 if (!out[i])
			 return false;
		 have[i] = true;
		 if (trunc && *off >= len && out_trunc)
			 out_trunc[i] = true;
		 if (*off < len)
			 (*off)++;   /* skip the field's NUL */
	 }
	 return true;
 }

 static bool fill_exec_argv_bodies(struct stream_ctx *ctx, struct decoded_record *r)
 {
	 size_t len, off = 0;
	 bool tr;
	 unsigned nargv, nenv;

	 if (!r->spec->is_exec || !r->body_flag)
		 return true;
	 /* generator always emits one SA stream (argv ++ env; empty when both 0) */
	 if (!collect_body_stream(ctx, BODY_TYPE_SA, g_stream_buf,
							  sizeof(g_stream_buf), &len, &tr))
		 return r->argc == 0 && r->envc == 0;
	 if (tr)
		 r->truncated = true;

	 nargv = r->argc;   /* uint8_t (0..255) < EXEC_ARGC_MAX (256): always fits */
	 nenv  = r->envc;   /* uint8_t (0..255) < EXEC_ENVC_MAX (256): always fits */

	 if (!r->ex && !(r->ex = calloc(1, sizeof(*r->ex))))
		 return false;
	 /* argv first, then env, from the ONE shared SA stream. */
	 if (!split_sa_run(g_stream_buf, len, tr, &off,
					   r->ex->argv, r->ex->argv_have, r->ex->argv_trunc, nargv))
		 return false;
	 return split_sa_run(g_stream_buf, len, tr, &off,
						 r->ex->env, r->ex->env_have, r->ex->env_trunc, nenv);
 }

 static bool assemble_bodies_for_record(slot_t **stream, size_t stream_len,
										size_t base_pos, struct decoded_record *r)
 {
	 struct stream_ctx ctx;
	 bool ok = true;
 
	 if (!r->body_flag)
		 return true;
 
	 memset(&ctx, 0, sizeof(ctx));
	 ctx.stream = stream;
	 ctx.stream_len = stream_len;
	 ctx.base_pos = base_pos;
	 ctx.next_pos = base_pos + 1U;
	 ctx.anchor_seq56 = r->seq56;
	 ctx.base_vcpu = r->vcpu;
	 ctx.base_tid = r->tid;
	 ctx.record_id = r->record_id;
 
	 if (!fill_a_spill_if_needed(&ctx, r))
		 ok = false;
	 if (ok && r->spec->is_exec) {
		 if (!fill_exec_path_body(&ctx, r))
			 ok = false;
		 if (ok && !fill_exec_argv_bodies(&ctx, r))
			 ok = false;
	 } else if (ok) {
		 if (!fill_s_bodies(&ctx, r))
			 ok = false;
		 if (ok && !fill_d_body(&ctx, r))
			 ok = false;
	 }
 
	 if (!ok) {
		 r->missing_body = true;
		 g_stats.body_missing++;
		 err_hist_add("missing_body", r->record_id, r->vcpu, r->tid, r->seq56, r->slot_index);
	 }
 
	 if (ctx.repaired_seen)
		 r->repaired = true;
 
	 return ok;
 }
 
 /* ============================================================
  * 11. Logical record output helpers
  * ============================================================ */
 
 static void print_escaped(const char *s)
 {
	 const unsigned char *p = (const unsigned char *)s;
 
	 putchar('"');
	 if (s) {
		 while (*p) {
			 unsigned char c = *p++;
			 switch (c) {
			 case '\\': fputs("\\\\", stdout); break;
			 case '"': fputs("\\\"", stdout); break;
			 case '\n': fputs("\\n", stdout); break;
			 case '\r': fputs("\\r", stdout); break;
			 case '\t': fputs("\\t", stdout); break;
			 default:
				 if (c < 0x20 || c >= 0x7f)
					 printf("\\x%02x", c);
				 else
					 putchar(c);
				 break;
			 }
		 }
	 }
	 putchar('"');
 }
 
 static void print_hex_bytes(const uint8_t *p, size_t n)
 {
	 size_t i;
	 for (i = 0; i < n; i++)
		 printf("%02x", p[i]);
 }
 
 static const char *layout_kind_name(enum layout_kind k);
 
 static const char *arg_label(const struct decoded_record *r, unsigned idx)
{
	uint8_t id = r->record_id;

	switch (id) {
	case PIPE_EX_ID_EXT_pipe:
	case PIPE_EX_ID_EXT_pipe2:
	case SOCKPAIR_EX_ID_EXT_socketpair:
		return idx == 0 ? "fd_pair_or_ret" : NULL;

	case KILL_EX_kill:
	case KILL_EX_tkill:
	case KILL_EX_tgkill:
	case PTRACE_EX_ptrace:
	case RMDIR_EX_rmdir:
	case CHDIR_EX_chdir:
	case INITMOD_EX_init_module:
	case UNLINK_EX_unlink:
	case SYMLINK_EX_symlink:
	case LINK_EX_link:
	case RENAME_EX_rename:
		return idx == 0 ? "ret" : NULL;

	case CLONE_EN_clone:
	case CLONE_EN_clone3:
		return idx == 0 ? "clone_flags" : NULL;

	case EXIT_EN_exit:
	case EXITGRP_EN_exit_group:
		return idx == 0 ? "error_code" : NULL;

	case DUP_EX_ID_EXT_dup:
	case DUP_EX_ID_EXT_fcntl:
	case DUP2_EX_ID_EXT_dup2:
	case DUP2_EX_ID_EXT_dup3:
		return idx == 0 ? "oldfd" :
		       idx == 1 ? "newfd_or_ret" : NULL;

	case KILL_EN_kill:
		return idx == 0 ? "target_pid" :
		       idx == 1 ? "sig" : NULL;

	case KILL_EN_tkill:
		return idx == 0 ? "target_tid" :
		       idx == 1 ? "sig" : NULL;

	case KILL_EN_tgkill:
		return idx == 0 ? "target" :
		       idx == 1 ? "sig" : NULL;

	case PTRACE_EN_ptrace:
		return idx == 0 ? "request" :
		       idx == 1 ? "target_pid" : NULL;

	case FTRUNC_EX_ftruncate:
		return idx == 0 ? "proc_fd" :
		       idx == 1 ? "length" :
		       idx == 2 ? "fd_retbit" : NULL;

	case CLOSE_EN_close:
		return idx == 0 ? "fd" : NULL;

	case READ_EX_read:
	case READ_EX_readv:
	case READ_EX_recvmsg:
	case READ_EX_recvmmsg:
	case READ_EX_pread64:
	case READ_EX_preadv:
	case READ_EX_preadv2:
	case WRITE_EX_write:
	case WRITE_EX_writev:
	case WRITE_EX_pwrite64:
	case WRITE_EX_pwritev:
	case WRITE_EX_pwritev2:
	case WRITE_EX_sendmsg:
	case WRITE_EX_sendmmsg:
	case VMSPLICE_EX_vmsplice:
	case FCHDIR_EX_fchdir:
		return idx == 0 ? "fd" :
		       idx == 1 ? "proc_fd" :
		       idx == 2 ? "ret" : NULL;

	case XFER_EX_sendfile64:
	case XFER_EX_copy_file_range:
	case XFER_EX_splice:
	case XFER_EX_tee:
		/* one record, both endpoints: base A1..A3 = in_fd/in_obj/out_fd,
		 * A-body = out_obj/ret */
		return idx == 0 ? "in_fd" :
		       idx == 1 ? "in_obj" :
		       idx == 2 ? "out_fd" :
		       idx == 3 ? "out_obj" :
		       idx == 4 ? "ret" : NULL;

	case MPROTECT_EX_mprotect:
		return idx == 0 ? "start" :
		       idx == 1 ? "len" :
		       idx == 2 ? "ret_prot3" : NULL;

	case FCHMOD_EX_fchmod:
		return idx == 0 ? "mode" :
		       idx == 1 ? "proc_fd" :
		       idx == 2 ? "fd_ret8" : NULL;

	case FORK_EX_fork:
	case FORK_EX_vfork:
	case CLONE_EX_clone:
	case CLONE_EX_clone3:
	case EXECVE_EX_execve:
	case EXECVE_EX_execveat:
		return idx == 0 ? "uidgid" :
		       idx == 1 ? "cgroup_id" :
		       idx == 2 ? "parent_ret" : NULL;

	case FCHOWN_EX_fchown:
		return idx == 0 ? "uid" :
		       idx == 1 ? "gid" :
		       idx == 2 ? "fd_ret8" :
		       idx == 3 ? "proc_fd" : NULL;

	case SETUID_EX_setuid:
		return idx == 0 ? "uid" :
		       idx == 1 ? "ret" : NULL;

	case SETUID_EX_setreuid:
		return idx == 0 ? "ruid" :
		       idx == 1 ? "euid" :
		       idx == 2 ? "ret" : NULL;

	case SETUID_EX_setresuid:
		return idx == 0 ? "ruid" :
		       idx == 1 ? "euid" :
		       idx == 2 ? "suid" :
		       idx == 3 ? "ret" : NULL;

	case SETGID_EX_setgid:
		return idx == 0 ? "gid" :
		       idx == 1 ? "ret" : NULL;

	case SETGID_EX_setregid:
		return idx == 0 ? "rgid" :
		       idx == 1 ? "egid" :
		       idx == 2 ? "ret" : NULL;

	case SETGID_EX_setresgid:
		return idx == 0 ? "rgid" :
		       idx == 1 ? "egid" :
		       idx == 2 ? "sgid" :
		       idx == 3 ? "ret" : NULL;

	case MMAP_EX_mmap:
		/* wire order: base A1..A3 = obj/addr/flags, A4/A5 = len/ret_prot3 */
		return idx == 0 ? "proc_fd" :
		       idx == 1 ? "addr" :
		       idx == 2 ? "flags" :
		       idx == 3 ? "len" :
		       idx == 4 ? "ret_prot3" : NULL;

	case TRUNC_EX_truncate:
		return idx == 0 ? "length" :
		       idx == 1 ? "ret" : NULL;

	case UMOUNT_EX_umount:
		return idx == 0 ? "flags" :
		       idx == 1 ? "ret" : NULL;

	case UNLINK_EX_unlinkat:
		return idx == 0 ? "dirfd" :
		       idx == 1 ? "proc_dirfd" :
		       idx == 2 ? "ret" : NULL;

	case MKDIR_EX_mkdir:
		return idx == 0 ? "mode" :
		       idx == 1 ? "ret" : NULL;

	case MKDIR_EX_mkdirat:
		return idx == 0 ? "dirfd" :
		       idx == 1 ? "proc_dirfd" :
		       idx == 2 ? "mode_ret32" : NULL;

	case MKNOD_EX_mknod:
		return idx == 0 ? "dev" :
		       idx == 1 ? "mode_ret8" : NULL;

	case MKNOD_EX_mknodat:
		return idx == 0 ? "dirfd" :
		       idx == 1 ? "dev" :
		       idx == 2 ? "mode_ret8" :
		       idx == 3 ? "proc_dirfd" : NULL;

	case CHMOD_EX_chmod:
		return idx == 0 ? "mode" :
		       idx == 1 ? "ret" : NULL;

	case CHMOD_EX_fchmodat:
		return idx == 0 ? "dirfd" :
		       idx == 1 ? "mode" :
		       idx == 2 ? "ret" :
		       idx == 3 ? "proc_dirfd" : NULL;

	case FINITMOD_EX_finit_module:
		return idx == 0 ? "fd" :
		       idx == 1 ? "flags" :
		       idx == 2 ? "ret" :
		       idx == 3 ? "proc_fd" : NULL;

	case OPEN_EX_open:
		return idx == 0 ? "mode_flags" :
		       idx == 1 ? "ret_fd" :
		       idx == 2 ? "opened_obj" : NULL;

	case OPEN_EX_openat:
		return idx == 0 ? "mode_flags" :
		       idx == 1 ? "dirfd" :
		       idx == 2 ? "ret_fd" :
		       idx == 3 ? "dir_obj" :
		       idx == 4 ? "opened_obj" : NULL;

	case OPEN_EX_creat:
		return idx == 0 ? "mode" :
		       idx == 1 ? "ret_fd" :
		       idx == 2 ? "opened_obj" : NULL;

	case CHOWN_EX_chown:
	case CHOWN_EX_lchown:
		return idx == 0 ? "uid" :
		       idx == 1 ? "gid" :
		       idx == 2 ? "ret" : NULL;

	case CHOWN_EX_fchownat:
		return idx == 0 ? "dirfd" :
		       idx == 1 ? "uid" :
		       idx == 2 ? "gid" :
		       idx == 3 ? "dir_obj" :
		       idx == 4 ? "flags_ret8" : NULL;

	case SYMLINK_EX_symlinkat:
		return idx == 0 ? "new_dirfd" :
		       idx == 1 ? "new_dir_obj" :
		       idx == 2 ? "ret" : NULL;

	case LINK_EX_linkat:
		return idx == 0 ? "old_dirfd" :
		       idx == 1 ? "new_dirfd" :
		       idx == 2 ? "flags_ret32" :
		       idx == 3 ? "old_dir_obj" :
		       idx == 4 ? "new_dir_obj" : NULL;

	case RENAME_EX_renameat:
		return idx == 0 ? "old_dirfd" :
		       idx == 1 ? "new_dirfd" :
		       idx == 2 ? "ret" :
		       idx == 3 ? "old_dir_obj" :
		       idx == 4 ? "new_dir_obj" : NULL;

	case RENAME_EX_renameat2:
		return idx == 0 ? "old_dirfd" :
		       idx == 1 ? "new_dirfd" :
		       idx == 2 ? "flags_ret32" :
		       idx == 3 ? "old_dir_obj" :
		       idx == 4 ? "new_dir_obj" : NULL;

	case MOUNT_EX_mount:
		return idx == 0 ? "flags" :
		       idx == 1 ? "ret" : NULL;

	case BIND_EX_bind:
	case GETPEER_EX_getpeername:
		return idx == 0 ? "fd" :
		       idx == 1 ? "ret" : NULL;

	case SENDTO_EX_sendto:
	case RECVFROM_EX_recvfrom:
		/* unified A3D1: (fd, proc(fd), ret) + optional sockaddr D-field */
		return idx == 0 ? "fd" :
		       idx == 1 ? "proc_fd" :
		       idx == 2 ? "ret" : NULL;

	case ACCEPT_EX_accept:
	case ACCEPT_EX_accept4:
		return idx == 0 ? "listen_fd" :
		       idx == 1 ? "ret_fd" :
		       idx == 2 ? "opened_obj" : NULL;

	case CONNECT_EX_connect:
		return idx == 0 ? "fd" :
		       idx == 1 ? "fd_obj_or_fd" :
		       idx == 2 ? "ret" : NULL;

	case EXECVE_EN_execveat:
		return idx == 0 ? "flags" :
		       idx == 1 ? "fd_arg" :
		       idx == 2 ? "proc_fd" : NULL;

	/* --- kernel-internal fentry hooks (KFILE 96-102) --- */
	case KFILE_EX_vfs_mkdir:
	case KFILE_EX_vfs_create:
		return idx == 0 ? "dir_inode_ino" :
		       idx == 1 ? "mode" : NULL;

	case KFILE_EX_filp_open:
		return idx == 0 ? "flags" :
		       idx == 1 ? "mode" : NULL;

	case KFILE_EX_dio_write:          /* before the I/O: the length asked for */
		return idx == 0 ? "inode_ino" :
		       idx == 1 ? "count" :
		       idx == 2 ? "invalidate_ret" : NULL;

	case KFILE_EX___kernel_write:
	case KFILE_EX_pagecache_write:
		return idx == 0 ? "inode_ino" :
		       idx == 1 ? "count" :
		       idx == 2 ? "written" : NULL;

	case KFILE_EX___kernel_read:
		return idx == 0 ? "inode_ino" :
		       idx == 1 ? "count" :
		       idx == 2 ? "read_bytes" : NULL;

	case KFILE_EX_vfs_unlink:
	case KFILE_EX_vfs_rmdir:
		return idx == 0 ? "dir_inode_ino" : NULL;

	/* --- kernel-internal fentry hooks (KNET 103-106) --- */
	case KNET_EX_sock_create_kern:
		return idx == 0 ? "family" :
		       idx == 1 ? "type" :
		       idx == 2 ? "protocol" : NULL;

	case KNET_EX_kernel_bind:
	case KNET_EX_kernel_connect:
		return idx == 0 ? "family" :
		       idx == 1 ? "port" : NULL;

	case KNET_EX_kernel_sendmsg:
		return idx == 0 ? "family" :
		       idx == 1 ? "size" : NULL;

	default:
		return NULL;
	}
}

 static const char *str_label(const struct decoded_record *r, unsigned idx)
 {
	 uint8_t id = r->record_id;
 
	 if (idx >= 3)
		 return NULL;
 
	 switch (id) {
	 case INITMOD_EX_init_module:
	 case FINITMOD_EX_finit_module:
		 return idx == 0 ? "uargs" : NULL;
	 case MOUNT_EX_mount:
		 return idx == 0 ? "dev" : idx == 1 ? "dir" : idx == 2 ? "type" : NULL;
	 case SYMLINK_EX_symlink:
	 case SYMLINK_EX_symlinkat:
		 return idx == 0 ? "target" : idx == 1 ? "linkpath" : NULL;
	 case LINK_EX_link:
	 case LINK_EX_linkat:
		 return idx == 0 ? "oldpath" : idx == 1 ? "newpath" : NULL;
	 case RENAME_EX_rename:
	 case RENAME_EX_renameat:
	 case RENAME_EX_renameat2:
		 return idx == 0 ? "oldpath" : idx == 1 ? "newpath" : NULL;
	 case EXECVE_EN_execve:
	 case EXECVE_EN_execveat:
		 return idx == 0 ? "path" : NULL;
	 /* kernel-internal hooks are numeric-only, no string body */
	 default:
		 return idx == 0 ? "path" : idx == 1 ? "path2" : idx == 2 ? "path3" : NULL;
	 }
 }
 
 static bool label_wants_hex(const char *label, int64_t v)
 {
	 if (!label)
		 return false;
 
	 if (strstr(label, "obj") || strstr(label, "proc") ||
		 strstr(label, "cgroup") || strstr(label, "uidgid"))
		 return v >= 0 || v < -4096;
 
	 if (strstr(label, "flags") || strstr(label, "mode_") ||
		 strstr(label, "ret8") || strstr(label, "ret32") ||
		 strstr(label, "prot") || strstr(label, "fd_ret") ||
		 strstr(label, "pair"))
		 return true;
 
	 if (!strcmp(label, "addr") || !strcmp(label, "start"))
		 return true;
 
	 return false;
 }
 
 /*
  * Unpack helpers mirror the packing in src/guest/vmlog/src/vmlog.c:
  *   fd_ret8  : get_fd_ret8(fd, ret)  = ((__u64)fd << 8) | (__u8)ret
  *   fd_retbit: ftruncate a3          = ((__u64)(__u32)fd << 1) | (ret & 1)
  *   ret_prot3: xom_ret_prot3(ret, prot) = ((__u64)ret << 3) | prot_bits
  *              (prot_bits: READ=4, WRITE=2, EXEC=1)
  */
 static void unpack_parent_ret(int64_t v, uint32_t *parent_tid, int32_t *ret)
 {
	 uint64_t u = (uint64_t)v;

	 *parent_tid = (uint32_t)(u >> 32);
	 *ret        = (int32_t)(u & 0xffffffffu);
 }

 static void unpack_fd_ret8(int64_t v, int64_t *fd_out, int *ret_out)
 {
	 uint64_t p = (uint64_t)v;
 
	 *fd_out = (int64_t)(p >> 8);
	 *ret_out = (int)(int8_t)(p & 0xff);
 }
 
 static void unpack_ret_prot3(int64_t v, int64_t *ret_out, unsigned *prot_out)
 {
	 *ret_out = v >> 3;          /* arithmetic: -errno survives the shift */
	 *prot_out = (unsigned)(v & 7);
 }

 static void unpack_fd_retbit(int64_t v, int32_t *fd_out, int *ret_bit_out)
 {
	 uint64_t p = (uint64_t)v;
 
	 /*
	  * (__u32)fd << 1 can set bit 32 (e.g. fd=-100). In that case the wire
	  * scalar is stored as a 64-bit value and must be shifted in u64 space.
	  * When the pack fits in 32 bits (e.g. fd=-1), truncate to u32 first
	  * then arithmetic-shift as signed 32-bit.
	  */
	 if (p > UINT32_MAX)
		 *fd_out = (int32_t)(p >> 1);
	 else
		 *fd_out = ((int32_t)(uint32_t)p) >> 1;
	 *ret_bit_out = (int)(p & 1U);
 }
 
 /*
  * KILL_EN target wire encoding (emit_kill_en):
  *   kill  : A1 = pid
  *   tkill : A1 = (__u32)pid << 32
  *   tgkill: A1 = ((__u64)pid << 32) | tgid
  */
 static bool print_kill_en_arg(const struct decoded_record *r, unsigned idx)
 {
	 uint8_t id = r->record_id;
	 int64_t v;
	 uint64_t raw;
	 int32_t tid_hi;
	 int32_t tgid_lo;

	 if (id != KILL_EN_kill && id != KILL_EN_tkill && id != KILL_EN_tgkill)
		 return false;

	 if (!r->a_have[idx])
		 return false;

	 v = r->a[idx];

	 if (idx == 1) {
		 printf(" A2.sig=%" PRId64, v);
		 return true;
	 }

	 if (idx != 0)
		 return false;

	 if (id == KILL_EN_kill) {
		 printf(" A1.target_pid=%" PRId64, v);
		 return true;
	 }

	 raw = (uint64_t)v;
	 tid_hi = (int32_t)(uint32_t)(raw >> 32);

	 if (id == KILL_EN_tkill) {
		 printf(" A1.target_tid=%" PRId32, tid_hi);
		 return true;
	 }

	 tgid_lo = (int32_t)(uint32_t)(raw & 0xffffffffU);
	 printf(" A1.target={tid=%" PRId32 ",tgid=%" PRId32 "}", tid_hi, tgid_lo);
	 return true;
 }

 static void print_arg_field(unsigned idx, const char *label, int64_t v)
 {
	 printf(" A%u", idx + 1U);
	 if (label)
		 printf(".%s", label);
	 putchar('=');
 
	 if (label && !strcmp(label, "parent_ret")) {
		 uint32_t parent_tid;
		 int32_t ret;

		 unpack_parent_ret(v, &parent_tid, &ret);
		 printf("{parent_tid=%u, ret=%d}", parent_tid, ret);
		 return;
	 }

	 if (label && !strcmp(label, "fd_ret8")) {
		 int64_t fd;
		 int ret8;

		 unpack_fd_ret8(v, &fd, &ret8);
		 printf("{fd=%" PRId64 ", ret=%d}", fd, ret8);
		 return;
	 }

	 if (label && !strcmp(label, "ret_prot3")) {
		 int64_t ret;
		 unsigned prot;

		 unpack_ret_prot3(v, &ret, &prot);
		 if (ret < 0)
			 printf("{ret=%" PRId64, ret);
		 else
			 printf("{ret=0x%" PRIx64, (uint64_t)ret);
		 printf(", prot=%c%c%c}", (prot & 4) ? 'r' : '-',
			(prot & 2) ? 'w' : '-', (prot & 1) ? 'x' : '-');
		 return;
	 }

	 if (label && !strcmp(label, "fd_retbit")) {
		 int32_t fd;
		 int ret_bit;
 
		 unpack_fd_retbit(v, &fd, &ret_bit);
		 printf("{fd=%" PRId32 ", ret_bit=%d}", fd, ret_bit);
		 return;
	 }
 
	 if (label_wants_hex(label, v))
		 printf("0x%016" PRIx64, (uint64_t)v);
	 else
		 printf("%" PRId64, v);
 }
 
 static const char *sockaddr_family_name(uint16_t family)
 {
	 switch (family) {
	 case 1: return "AF_UNIX";
	 case 2: return "AF_INET";
	 case 10: return "AF_INET6";
	 case 16: return "AF_NETLINK";
	 default: return "AF_UNKNOWN";
	 }
 }
 
 static void print_sockaddr_extra(const uint8_t *d, size_t n)
 {
	 uint16_t family;
 
	 if (n < 2)
		 return;
 
	 family = read_le16(d);
	 printf(" D1.family=%s", sockaddr_family_name(family));
 
	 if (family == 2 && n >= 8) {
		 uint16_t port = ((uint16_t)d[2] << 8) | d[3];
		 printf(" D1.addr=%u.%u.%u.%u:%u", d[4], d[5], d[6], d[7], port);
	 } else if (family == 10 && n >= 28) {
		 uint16_t port = ((uint16_t)d[2] << 8) | d[3];
		 printf(" D1.port=%u", port);
	 } else if (family == 16 && n >= 12) {
		 uint32_t nl_pid = read_le32(d + 4);
		 uint32_t nl_groups = read_le32(d + 8);
		 printf(" D1.nl_pid=%u D1.nl_groups=0x%08x", nl_pid, nl_groups);
	 }
 }
 
 static bool account_record(const struct decoded_record *r)
 {
	 if (g_opt.pid_filter_on && r->pid != g_opt.pid_filter) {
		 g_stats.filtered++;
		 return false;
	 }

	 g_stats.records_emitted++;
	 /* Truncated bodies are informational (==others==); they do not reduce
	  * record_health.  Malformed / missing-body records still do. */
	 if (r->malformed || r->missing_body)
		 g_stats.records_unhealthy++;

	 return true;
 }

 static bool record_is_suspicious(const struct decoded_record *r)
 {
	 return r->malformed || r->missing_body || r->repaired || r->truncated;
 }

 /* ============================================================
  * Derived A0 birth / rebirth records
  * ============================================================ */

#ifndef CLONE_THREAD
#define CLONE_THREAD 0x00010000
#endif

#define CLONE_STATE_MAX 128

 struct clone_state {
	 bool valid;
	 uint32_t pid;
	 uint32_t tid;
	 int64_t  flags;
 };

 static struct clone_state g_clone_state[CLONE_STATE_MAX];

 static void remember_clone_flags(uint32_t pid, uint32_t tid, int64_t flags)
 {
	 unsigned i;

	 for (i = 0; i < CLONE_STATE_MAX; i++) {
		 if (!g_clone_state[i].valid) {
			 g_clone_state[i].valid = true;
			 g_clone_state[i].pid   = pid;
			 g_clone_state[i].tid   = tid;
			 g_clone_state[i].flags = flags;
			 return;
		 }
	 }
	 /* table full — overwrite slot 0 (very unlikely in practice) */
	 g_clone_state[0].valid = true;
	 g_clone_state[0].pid   = pid;
	 g_clone_state[0].tid   = tid;
	 g_clone_state[0].flags = flags;
 }

 static bool take_clone_flags(uint32_t pid, uint32_t tid, int64_t *flags_out)
 {
	 unsigned i;

	 for (i = 0; i < CLONE_STATE_MAX; i++) {
		 if (g_clone_state[i].valid &&
		     g_clone_state[i].pid == pid &&
		     g_clone_state[i].tid == tid) {
			 *flags_out = g_clone_state[i].flags;
			 g_clone_state[i].valid = false;
			 return true;
		 }
	 }
	 return false;
 }

 static bool account_derived_record(uint32_t pid)
 {
	 if (g_opt.pid_filter_on && pid != g_opt.pid_filter) {
		 g_stats.filtered++;
		 return false;
	 }

	 g_stats.records_emitted++;
	 g_stats.records_derived++;
	 return true;
 }

 static void emit_derived_a0_birth(const struct decoded_record *src,
				   const char *name,
				   uint32_t child_pid,
				   uint32_t child_tid,
				   uint32_t parent_tid,
				   bool have_flags,
				   int64_t clone_flags)
 {
	 if (!account_derived_record(child_pid))
		 return;

	 if (!g_opt.show_all) {
		 if (!g_opt.debug)
			 return;
	 }

	 printf("[%" PRIu64 "] %-16s %s"
		" pid=%u tid=%u vcpu=%u seq=%" PRIu64
		" rid=derived layout=A0 derived=1 from=%s"
		" parent_pid=%u parent_tid=%u child_pid=%u",
		++g_output_seq,
		name,
		fmt_rel(src->ts),
		child_pid,
		child_tid,
		src->vcpu,
		src->seq56,
		src->spec->name,
		src->pid,
		parent_tid,
		child_pid);

	 if (have_flags)
		 printf(" clone_flags=0x%016" PRIx64, (uint64_t)clone_flags);

	 putchar('\n');
 }

 static void emit_derived_clone_thread_birth(const struct decoded_record *src,
					     uint32_t pid,
					     uint32_t tid,
					     uint32_t parent_tid,
					     int64_t uidgid,
					     int64_t cgroup_id,
					     int64_t clone_flags)
 {
	 uint32_t uid = (uint32_t)((uint64_t)uidgid >> 32);
	 uint32_t gid = (uint32_t)((uint64_t)uidgid & 0xffffffffu);

	 if (!account_derived_record(pid))
		 return;

	 if (!g_opt.show_all) {
		 if (!g_opt.debug)
			 return;
	 }

	 printf("[%" PRIu64 "] %-16s %s"
		" pid=%u tid=%u vcpu=%u seq=%" PRIu64
		" rid=derived layout=A0 derived=1 from=%s"
		" parent_tid=%u uid=%u gid=%u cgroup=%" PRIu64
		" clone_flags=0x%016" PRIx64 "\n",
		++g_output_seq,
		"clone_thread_birth",
		fmt_rel(src->ts),
		pid,
		tid,
		src->vcpu,
		src->seq56,
		src->spec->name,
		parent_tid,
		uid,
		gid,
		(uint64_t)cgroup_id,
		(uint64_t)clone_flags);
 }

 static void emit_derived_exec_rebirth(const struct decoded_record *src,
				       const char *name,
				       uint32_t parent_tid)
 {
	 if (!account_derived_record(src->pid))
		 return;

	 if (!g_opt.show_all) {
		 if (!g_opt.debug)
			 return;
	 }

	 printf("[%" PRIu64 "] %-16s %s"
		" pid=%u tid=%u vcpu=%u seq=%" PRIu64
		" rid=derived layout=A0 derived=1 from=%s"
		" rebirth=1 parent_tid=%u\n",
		++g_output_seq,
		name,
		fmt_rel(src->ts),
		src->pid,
		src->tid,
		src->vcpu,
		src->seq56,
		src->spec->name,
		parent_tid);
 }

 static void emit_derived_lifecycle_records(const struct decoded_record *r)
 {
	 uint32_t parent_tid;
	 int32_t  ret;
	 int64_t  flags = 0;
	 bool     have_flags;

	 switch (r->record_id) {

	 case CLONE_EN_clone:
	 case CLONE_EN_clone3:
		 if (r->a_have[0])
			 remember_clone_flags(r->pid, r->tid, r->a[0]);
		 break;

	 case FORK_EX_fork:
	 case FORK_EX_vfork:
		 if (!r->a_have[2])
			 break;
		 unpack_parent_ret(r->a[2], &parent_tid, &ret);
		 if (ret > 0) {
			 emit_derived_a0_birth(
				 r,
				 r->record_id == FORK_EX_fork ? "fork_birth" : "vfork_birth",
				 (uint32_t)ret,
				 (uint32_t)ret,
				 parent_tid,
				 false, 0);
			 g_stats.derived_birth++;
		 }
		 break;

	 case CLONE_EX_clone:
	 case CLONE_EX_clone3:
		 if (!r->a_have[2])
			 break;
		 unpack_parent_ret(r->a[2], &parent_tid, &ret);
		 have_flags = take_clone_flags(r->pid, r->tid, &flags);
		 if (ret > 0) {
			 if (have_flags && (flags & CLONE_THREAD)) {
				 emit_derived_clone_thread_birth(
					 r,
					 r->pid,
					 (uint32_t)ret,
					 parent_tid,
					 r->a_have[0] ? r->a[0] : 0,
					 r->a_have[1] ? r->a[1] : 0,
					 flags);
				 g_stats.derived_thread_birth++;
			 } else {
				 emit_derived_a0_birth(
					 r,
					 r->record_id == CLONE_EX_clone ? "clone_birth" : "clone3_birth",
					 (uint32_t)ret,
					 (uint32_t)ret,
					 parent_tid,
					 have_flags, flags);
				 g_stats.derived_birth++;
			 }
		 }
		 break;

	 case EXECVE_EX_execve:
	 case EXECVE_EX_execveat:
		 if (!r->a_have[2])
			 break;
		 unpack_parent_ret(r->a[2], &parent_tid, &ret);
		 if (ret == 0) {
			 emit_derived_exec_rebirth(
				 r,
				 r->record_id == EXECVE_EX_execve ? "execve_birth" : "execveat_birth",
				 parent_tid);
			 g_stats.derived_exec_rebirth++;
		 }
		 break;

	 default:
		 break;
	 }
 }

 static void print_record_line(const struct decoded_record *r)
 {
	 unsigned i;

	 printf("[%" PRIu64 "] %-16s %s" " pid=%u tid=%u vcpu=%u seq=%" PRIu64
			" rid=%u layout=%s",
			++g_output_seq, r->spec->name, fmt_rel(r->ts), r->pid, r->tid,
			r->vcpu, r->seq56, r->record_id, layout_kind_name(r->spec->layout));

	 if (r->spec->is_extension)
		 printf(" ext=1");
	 if (r->body_flag)
		 printf(" body=1");
	 if (r->malformed)
		 printf(" malformed=1");
	 if (r->missing_body)
		 printf(" missing_body=1");
	 if (r->repaired)
		 printf(" repaired=1");
	 if (r->truncated)
		 printf(" truncated=1");

	 for (i = 0; i < 5; i++) {
		 if (!r->a_have[i])
			 continue;
		 if (!print_kill_en_arg(r, i))
			 print_arg_field(i, arg_label(r, i), r->a[i]);
	 }

	 for (i = 0; i < 3; i++) {
		 if (r->s_have[i]) {
			 printf(" S%u.%s=", i + 1U, str_label(r, i));
			 print_escaped(r->s[i]);
			 if (r->s_trunc[i])
				 printf(" S%u.trunc=1", i + 1U);
		 }
	 }

	 if (r->d_have) {
		 printf(" D1.len=%zu", r->d_len);
		 print_sockaddr_extra(r->d, r->d_len);
		 printf(" D1.hex=0x");
		 print_hex_bytes(r->d, r->d_len);
		 if (r->d_trunc)
			 printf(" D1.trunc=1");
	 }

	 if (r->spec->is_exec) {
		 printf(" argc=%u", r->argc);
		 for (i = 0; r->ex && i < r->argc && i < EXEC_ARGC_MAX; i++) {
			 if (r->ex->argv_have[i]) {
				 printf(" argv[%u]=", i);
				 print_escaped(r->ex->argv[i]);
				 if (r->ex->argv_trunc[i])
					 printf(" argv[%u].trunc=1", i);
			 }
		 }
		 printf(" envc=%u", r->envc);
		 for (i = 0; r->ex && i < r->envc && i < EXEC_ENVC_MAX; i++) {
			 if (r->ex->env_have[i]) {
				 printf(" env[%u]=", i);
				 print_escaped(r->ex->env[i]);
				 if (r->ex->env_trunc[i])
					 printf(" env[%u].trunc=1", i);
			 }
		 }
	 }

	 putchar('\n');
 }

 static void emit_record(const struct decoded_record *r)
 {
	 if (!account_record(r))
		 return;

	 if (!g_opt.show_all) {
		 if (!g_opt.debug || !record_is_suspicious(r))
			 return;
	 }

	 print_record_line(r);
 }

 /* ============================================================
  * 12. Dispatch / orphan accounting / summary
  * ============================================================ */
 
 static bool slot_looks_like_body(const slot_t *s)
 {
	 struct body_info bi;
	 return decode_body_candidate(s, &bi);
 }
 
 struct record_vec {
	 struct decoded_record *v;
	 size_t n;
	 size_t cap;
 };
 
 static void record_vec_free(struct record_vec *rv)
 {
	 size_t i;
 
	 for (i = 0; i < rv->n; i++)
		 decoded_record_free(&rv->v[i]);
	 free(rv->v);
	 memset(rv, 0, sizeof(*rv));
 }
 
 static bool record_vec_push(struct record_vec *rv, const struct decoded_record *r)
 {
	 struct decoded_record *nv;
	 size_t ncap;
 
	 if (rv->n == rv->cap) {
		 ncap = rv->cap ? rv->cap * 2U : 4096U;
		 nv = realloc(rv->v, ncap * sizeof(*rv->v));
		 if (!nv)
			 return false;
		 rv->v = nv;
		 rv->cap = ncap;
	 }
 
	 rv->v[rv->n++] = *r;
	 return true;
 }
 
 static int cmp_record_ts(const void *a, const void *b)
 {
	 const struct decoded_record *ra = a;
	 const struct decoded_record *rb = b;
 
	 if (ra->ts < rb->ts)
		 return -1;
	 if (ra->ts > rb->ts)
		 return 1;
	 if (ra->vcpu < rb->vcpu)
		 return -1;
	 if (ra->vcpu > rb->vcpu)
		 return 1;
	 if (ra->seq56 < rb->seq56)
		 return -1;
	 if (ra->seq56 > rb->seq56)
		 return 1;
	 return 0;
 }

 static int cmp_record_ptr_ts(const void *a, const void *b)
 {
	 return cmp_record_ts(*(const struct decoded_record * const *)a,
			      *(const struct decoded_record * const *)b);
 }
 
 struct slot_ptr_vec {
	 slot_t **v;
	 size_t n;
	 size_t cap;
 };
 
 static void slot_ptr_vec_free(struct slot_ptr_vec *spv)
 {
	 free(spv->v);
	 memset(spv, 0, sizeof(*spv));
 }
 
 static bool slot_ptr_vec_push(struct slot_ptr_vec *spv, slot_t *s)
 {
	 slot_t **nv;
	 size_t ncap;
 
	 if (spv->n == spv->cap) {
		 ncap = spv->cap ? spv->cap * 2U : 1024U;
		 nv = realloc(spv->v, ncap * sizeof(*spv->v));
		 if (!nv)
			 return false;
		 spv->v = nv;
		 spv->cap = ncap;
	 }
 
	 spv->v[spv->n++] = s;
	 return true;
 }
 
 static int cmp_slot_ptr_seq56(const void *a, const void *b)
 {
	 const slot_t *sa = *(const slot_t * const *)a;
	 const slot_t *sb = *(const slot_t * const *)b;
 
	 if (sa->seq56 < sb->seq56)
		 return -1;
	 if (sa->seq56 > sb->seq56)
		 return 1;
	 if (sa->global_index < sb->global_index)
		 return -1;
	 if (sa->global_index > sb->global_index)
		 return 1;
	 return 0;
 }
 
 static bool build_vcpu_streams(slot_vec_t *sv, struct slot_ptr_vec streams[256])
 {
	 size_t i;
	 size_t count[256] = {0};

	 /* Size each stream once. */
	 for (i = 0; i < sv->n; i++)
		 count[sv->v[i].vcpu]++;
	 for (i = 0; i < 256; i++) {
		 if (count[i] && !(streams[i].v = malloc(count[i] * sizeof(*streams[i].v))))
			 return false;
		 streams[i].cap = count[i];
	 }
 
	 for (i = 0; i < sv->n; i++) {
		 if (!slot_ptr_vec_push(&streams[sv->v[i].vcpu], &sv->v[i]))
			 return false;
	 }
 
	 /* The flusher writes each vCPU's slots in seq order, so a stream is
	  * normally sorted already; check in one pass before sorting. */
	 for (i = 0; i < 256; i++) {
		 size_t j;

		 for (j = 1; j < streams[i].n; j++) {
			 if (cmp_slot_ptr_seq56(&streams[i].v[j - 1], &streams[i].v[j]) > 0)
				 break;
		 }
		 if (j < streams[i].n)
			 qsort(streams[i].v, streams[i].n, sizeof(streams[i].v[0]), cmp_slot_ptr_seq56);
	 }
 
	 return true;
 }
 
 static bool record_is_lifecycle(uint8_t id)
 {
	 switch (id) {
	 case CLONE_EN_clone: case CLONE_EN_clone3:
	 case CLONE_EX_clone: case CLONE_EX_clone3:
	 case FORK_EX_fork: case FORK_EX_vfork:
	 case EXECVE_EX_execve: case EXECVE_EX_execveat:
		 return true;
	 default:
		 return false;
	 }
 }

 static bool record_kept_for_emit(const struct decoded_record *r)
 {
	 if (g_opt.sample)
		 return false;          /* -sample keeps one per record id */
	 if (g_opt.show_all)
		 return true;
	 if (g_opt.debug && record_is_suspicious(r))
		 return true;
	 return record_is_lifecycle(r->record_id);
 }

 /* -sample prints, per record id, the latest record in time order. */
 static struct decoded_record g_sample[VMLOG_REC_MAX];

 static void sample_offer(struct decoded_record *r)
 {
	 struct decoded_record *cur;

	 if (!account_record(r) || r->record_id >= VMLOG_REC_MAX)
		 return;
	 cur = &g_sample[r->record_id];
	 if (cur->spec && cmp_record_ts(r, cur) < 0)
		 return;
	 decoded_record_free(cur);
	 *cur = *r;                 /* takes over r's strings */
	 memset(r, 0, sizeof(*r));
 }

 static bool g_streaming;     /* single compressed file, read as a stream */
 static bool stream_record_out(struct decoded_record *r, struct record_vec *out);

 /* Decode the slot at stream[i] (a base and the bodies that follow it).
  * Returns false only when memory runs out. */
 static bool dispatch_one(slot_t **stream, size_t stream_len, size_t i,
			  struct record_vec *out)
 {
	 {
		 struct decoded_record r;
		 slot_t *s = stream[i];
 
		 if (s->consumed)
			 return true;
 
		 /*
		  * Always try base decoding first.
		  *
		  * BODY_MAGIC is only a weak body-candidate filter. A normal base
		  * record can accidentally have BODY_MAGIC bits at BODY_OFF_META,
		  * so body-looking slots must not be skipped before base decoding.
		  */
		 if (!parse_base_slot(s, &r)) {
			 if (slot_looks_like_body(s)) {
				 /*
				  * Leave it unconsumed. If no later base consumes it as
				  * an expected body, dispatch_slots() will count it as
				  * body_orphan.
				  */
				 return true;
			 }
 
			 g_stats.unknown_record_id++;
			 debug_dump_slot("unknown_record_id", s,
					 "meta=0x%02x rec_id=%u max=%u",
					 s->bpf[BASE_OFF_META],
					 (unsigned)(s->bpf[BASE_OFF_META] & RECORD_ID_MASK),
					 (unsigned)VMLOG_REC_MAX);
			 return true;
		 }
 
		 s->consumed = true;
		 g_stats.bases_seen++;
 
		 {
			 bool base_malformed;
			 bool body_malformed;

			 base_malformed = r.malformed;
			 assemble_bodies_for_record(stream, stream_len, i, &r);
			 body_malformed = r.malformed && !base_malformed;

			 if (base_malformed) {
				 g_stats.base_broken++;
				 err_hist_add("base_broken", r.record_id, r.vcpu, r.tid,
						  r.seq56, r.slot_index);
			 }

			 if (body_malformed) {
				 g_stats.body_broken++;
				 err_hist_add("body_broken", r.record_id, r.vcpu, r.tid,
						  r.seq56, r.slot_index);
			 }
		 }

		 if (g_streaming)
			 return stream_record_out(&r, out);

		 /* Keep only what has to be visited in time order: every record
		  * for -all, the records -debug prints, and the ones the derived
		  * birth records come from. The rest are counted here and freed. */
		 if (!record_kept_for_emit(&r)) {
			 if (g_opt.sample)
				 sample_offer(&r);
			 else
				 account_record(&r);
			 decoded_record_free(&r);
			 return true;
		 }

		 if (!record_vec_push(out, &r)) {
			 decoded_record_free(&r);
			 return false;
		 }
 
		 memset(&r, 0, sizeof(r));
	 }
 
	 return true;
 }

 static bool dispatch_stream(slot_t **stream, size_t stream_len, struct record_vec *out)
 {
	 size_t i;

	 for (i = 0; i < stream_len; i++) {
		 if (!dispatch_one(stream, stream_len, i, out))
			 return false;
	 }
	 return true;
 }

 /* ============================================================
  * Streaming reader (one compressed file)
  *
  * The flusher writes each vCPU's slots in seq56 order, so a single file
  * can be decoded as it is read: each vCPU keeps a window of slots, and a
  * slot is decoded once STREAM_LOOKAHEAD later slots of its vCPU are in
  * (or the file has ended).  That is as far ahead as the whole-file
  * decoder can look for a body (BODY_SCAN_WINDOW past the record's last
  * body, at most five streams of BODY_STREAM_MAX_CHUNKS bodies), so the
  * records come out the same, and memory does not grow with the file.
  * Records leave in file order.  The derived birth records pair a clone's
  * entry and exit across vCPUs, so the records they come from wait in a
  * heap and leave in time order once every active vCPU has decoded past
  * them (each vCPU's records come in time order).
  * ============================================================ */
 #define STREAM_LOOKAHEAD (1U << 17)
 #define STREAM_CAP       (2U * STREAM_LOOKAHEAD)
 _Static_assert(STREAM_LOOKAHEAD > BODY_SCAN_WINDOW + 5U * BODY_STREAM_MAX_CHUNKS + 1U,
		"stream window shorter than the body search");

 /* A seq56 further than the window from its neighbour cannot be a moved
  * slot, and the flusher does not drop records: it is a damaged header,
  * counted once instead of as lost or misplaced slots. */
 #define SEQ_WILD ((uint64_t)STREAM_LOOKAHEAD)

 struct vstream {
	 slot_t *buf;
	 slot_t **p;          /* p[i] == &buf[i], what the decoder walks */
	 size_t n, cur;       /* buffered slots; next slot to decode */
	 size_t cap;          /* grows to STREAM_CAP, so a vCPU with few slots
	                       * (or a damaged vcpu byte) costs little */
	 uint64_t last_seq;   /* seq56 of the previous slot to arrive */
	 bool have_last;
	 uint64_t wild_seq;   /* the last wild seq56: two in a row re-anchor */
	 uint64_t prev_seq;   /* seq56 of the last slot decoded, in order */
	 bool have_prev;
	 uint64_t rec_ts;     /* time of the last record decoded */
	 bool have_rec;
	 uint64_t arrived;    /* g_stream_global when its last slot arrived */
 };
 static struct vstream g_vs[256];
 static struct vstream *g_cur_vs;
 static struct record_vec *g_stream_out;
 static uint64_t g_stream_global;
 static bool g_prepass;

 /* A vCPU with no slot among the last STREAM_STALE does not hold the
  * lifecycle heap back (an idle vCPU, or a damaged vcpu byte). */
 #define STREAM_STALE ((uint64_t)STREAM_CAP * 4U)
 #define STREAM_RELEASE_EVERY 4096U

 static struct record_vec g_life;   /* min-heap by cmp_record_ts */

 static void life_swap(size_t a, size_t b)
 {
	 struct decoded_record t = g_life.v[a];

	 g_life.v[a] = g_life.v[b];
	 g_life.v[b] = t;
 }

 static bool life_push(const struct decoded_record *r)
 {
	 size_t i;

	 if (!record_vec_push(&g_life, r))
		 return false;
	 for (i = g_life.n - 1; i > 0; i = (i - 1) / 2) {
		 if (cmp_record_ts(&g_life.v[(i - 1) / 2], &g_life.v[i]) <= 0)
			 break;
		 life_swap(i, (i - 1) / 2);
	 }
	 return true;
 }

 /* Hand the records older than ts (all of them if all) to the derived
  * pairing, in time order. */
 static void life_release(uint64_t ts, bool all)
 {
	 while (g_life.n && (all || g_life.v[0].ts < ts)) {
		 struct decoded_record r = g_life.v[0];
		 size_t i = 0;

		 g_life.v[0] = g_life.v[--g_life.n];
		 for (;;) {
			 size_t l = 2 * i + 1, m = i;

			 if (l < g_life.n && cmp_record_ts(&g_life.v[l], &g_life.v[m]) < 0)
				 m = l;
			 if (l + 1 < g_life.n && cmp_record_ts(&g_life.v[l + 1], &g_life.v[m]) < 0)
				 m = l + 1;
			 if (m == i)
				 break;
			 life_swap(i, m);
			 i = m;
		 }
		 if (!g_prepass)
			 emit_derived_lifecycle_records(&r);
		 decoded_record_free(&r);
	 }
 }

 static bool stream_advance(struct vstream *vs, bool final);

 /* Release what no active vCPU can still precede. Each vCPU first
  * decodes its old slots, so a stale one has none left and none of its
  * records can arrive after the release. */
 static bool life_release_ready(void)
 {
	 uint64_t w = UINT64_MAX;
	 unsigned i;

	 for (i = 0; i < 256; i++) {
		 struct vstream *vs = &g_vs[i];

		 if (!vs->buf)
			 continue;
		 if (vs->cur < vs->n && !stream_advance(vs, false))
			 return false;
		 if (g_stream_global - vs->arrived > STREAM_STALE)
			 continue;
		 if (!vs->have_rec)
			 return true;
		 if (vs->rec_ts < w)
			 w = vs->rec_ts;
	 }
	 if (w != UINT64_MAX)
		 life_release(w, false);
	 return true;
 }

 static bool stream_record_out(struct decoded_record *r, struct record_vec *out)
 {
	 (void)out;
	 if (g_cur_vs) {
		 g_cur_vs->rec_ts = r->ts;
		 g_cur_vs->have_rec = true;
	 }
	 if (g_opt.sample) {
		 sample_offer(r);
		 decoded_record_free(r);
		 return true;
	 }
	 emit_record(r);
	 if (!record_is_lifecycle(r->record_id)) {
		 decoded_record_free(r);
		 return true;
	 }
	 decoded_record_drop_strings(r);
	 if (!life_push(r))
		 return false;
	 memset(r, 0, sizeof(*r));
	 return true;
 }

 static bool stream_advance(struct vstream *vs, bool final)
 {
	 /* A slot also leaves the window once STREAM_STALE slots of any vCPU
	  * have arrived after it, so a slow vCPU does not hold the lifecycle
	  * heap back. */
	 while (final ? vs->cur < vs->n :
		(vs->n - vs->cur > STREAM_LOOKAHEAD ||
		 (vs->cur < vs->n &&
		  g_stream_global - vs->p[vs->cur]->global_index > STREAM_STALE))) {
		 slot_t *s = vs->p[vs->cur];
		 struct body_info bi;

		 /* In order, the reference only rises: a slot below it is one
		  * the window could not put back (counted on arrival), and one
		  * far above it is a damaged header (also counted on arrival). */
		 if (!vs->have_prev) {
			 vs->prev_seq = s->seq56;
			 vs->have_prev = true;
		 } else if (s->seq56 == vs->prev_seq) {
			 g_stats.seq_dup++;
		 } else if (s->seq56 > vs->prev_seq && s->seq56 <= vs->prev_seq + SEQ_WILD) {
			 if (s->seq56 > vs->prev_seq + 1U) {
				 g_stats.seq_gaps++;
				 g_stats.seq_missing += s->seq56 - vs->prev_seq - 1U;
			 }
			 vs->prev_seq = s->seq56;
		 }

		 g_cur_vs = vs;
		 if (!dispatch_one(vs->p, vs->n, vs->cur, g_stream_out))
			 return false;
		 g_cur_vs = NULL;
		 /* No later base can claim it: a body follows its base. */
		 if (!s->consumed && decode_body_candidate(s, &bi)) {
			 g_stats.body_orphan++;
			 debug_dump_slot("body_orphan", s,
					 "owner_tid=%u type=%u idx=%u end=%u trunc=%u",
					 bi.owner_tid, bi.type, bi.body_idx,
					 bi.end ? 1U : 0U, bi.trunc ? 1U : 0U);
		 }
		 vs->cur++;
	 }
	 return true;
 }

 static bool stream_feed(const uint8_t raw[SLOT_SIZE], unsigned file_index,
			 uint64_t file_slot_index)
 {
	 uint64_t th = read_le64(raw), seq = th & SEQ56_MASK;
	 struct vstream *vs = &g_vs[(uint8_t)(th >> 56)];
	 size_t j;

	 /* Order is checked as slots arrive; gaps and repeats once they are
	  * back in order (stream_advance), so a moved slot is not also a gap.
	  * A wild seq56 is counted once and does not become the reference. */
	 if (vs->have_last &&
	     (seq > vs->last_seq + SEQ_WILD || seq + SEQ_WILD < vs->last_seq) &&
	     seq != vs->wild_seq + 1U) {
		 g_stats.seq_wild++;
		 vs->wild_seq = seq;
	 } else {
		 if (vs->have_last && seq < vs->last_seq)
			 g_stats.seq_backward++;
		 vs->last_seq = seq;
		 vs->have_last = true;
	 }

	 /* Full: slide out the decoded slots if that frees half, else grow. */
	 if (vs->n == vs->cap && vs->cap < STREAM_CAP && (vs->cap == 0 || vs->cur < vs->cap / 2U)) {
		 size_t ncap = vs->cap ? vs->cap * 2U : 1024U;
		 slot_t *nb;
		 slot_t **np;

		 if (ncap > STREAM_CAP)
			 ncap = STREAM_CAP;
		 nb = realloc(vs->buf, ncap * sizeof(*nb));
		 if (!nb)
			 return false;
		 vs->buf = nb;
		 np = realloc(vs->p, ncap * sizeof(*np));
		 if (!np)
			 return false;
		 vs->p = np;
		 vs->cap = ncap;
		 for (j = 0; j < ncap; j++)
			 vs->p[j] = &vs->buf[j];
	 }
	 if (vs->n == vs->cap) {
		 memmove(vs->buf, vs->buf + vs->cur, (vs->n - vs->cur) * sizeof(*vs->buf));
		 vs->n -= vs->cur;
		 vs->cur = 0;
	 }

	 vs->arrived = g_stream_global;
	 if (g_stream_global % STREAM_RELEASE_EVERY == 0 && !life_release_ready())
		 return false;

	 j = vs->n++;
	 memset(&vs->buf[j], 0, sizeof(vs->buf[j]));
	 vs->buf[j].seq56 = seq;
	 vs->buf[j].vcpu = (uint8_t)(th >> 56);
	 memcpy(vs->buf[j].bpf, raw + TRANS_HEADER_SIZE, BPF_CHUNK_SIZE);
	 vs->buf[j].global_index = g_stream_global++;
	 vs->buf[j].file_slot_index = file_slot_index;
	 vs->buf[j].file_index = file_index;

	 /* A slot behind its predecessor (counted above) moves back into
	  * place among the slots not decoded yet, as the sort would put it. */
	 while (j > vs->cur && cmp_slot_ptr_seq56(&vs->p[j - 1], &vs->p[j]) > 0) {
		 slot_t t = vs->buf[j - 1];

		 vs->buf[j - 1] = vs->buf[j];
		 vs->buf[j] = t;
		 j--;
	 }

	 return stream_advance(vs, false);
 }

 static bool stream_finish(void)
 {
	 unsigned i;
	 bool ok = true;

	 for (i = 0; i < 256; i++) {
		 if (ok && g_vs[i].buf && !stream_advance(&g_vs[i], true))
			 ok = false;
	 }
	 life_release(0, true);
	 for (i = 0; i < 256; i++) {
		 free(g_vs[i].buf);
		 free(g_vs[i].p);
		 memset(&g_vs[i], 0, sizeof(g_vs[i]));
	 }
	 record_vec_free(&g_life);
	 return ok;
 }

 
 static bool dispatch_slots(slot_vec_t *sv, struct record_vec *out)
 {
	 struct slot_ptr_vec streams[256];
	 size_t i;
 
	 memset(streams, 0, sizeof(streams));
	 if (!build_vcpu_streams(sv, streams))
		 goto oom;
 
	 for (i = 0; i < 256; i++) {
		 if (streams[i].n && !dispatch_stream(streams[i].v, streams[i].n, out))
			 goto oom;
	 }
 
	 for (i = 0; i < sv->n; i++) {
		struct body_info bi;
	
		if (!sv->v[i].consumed && decode_body_candidate(&sv->v[i], &bi)) {
			g_stats.body_orphan++;
	
			debug_dump_slot("body_orphan", &sv->v[i],
					"owner_tid=%u type=%u idx=%u end=%u trunc=%u",
					bi.owner_tid,
					bi.type,
					bi.body_idx,
					bi.end ? 1U : 0U,
					bi.trunc ? 1U : 0U);
		}
	}
 
	 for (i = 0; i < 256; i++)
		 slot_ptr_vec_free(&streams[i]);
	 return true;
 
 oom:
	 fprintf(stderr, "out of memory while building per-vCPU streams\n");
	 for (i = 0; i < 256; i++)
		 slot_ptr_vec_free(&streams[i]);
	 return false;
 }
 
 static void emit_records_sorted(struct record_vec *rv)
 {
	 size_t i;
	 struct decoded_record **ord;

	 /* Sort pointers, not the records: a swap then moves 8 bytes. */
	 ord = malloc((rv->n ? rv->n : 1) * sizeof(*ord));
	 if (!ord) {
		 if (rv->n > 1)
			 qsort(rv->v, rv->n, sizeof(rv->v[0]), cmp_record_ts);
	 } else {
		 for (i = 0; i < rv->n; i++)
			 ord[i] = &rv->v[i];
		 if (rv->n > 1)
			 qsort(ord, rv->n, sizeof(ord[0]), cmp_record_ptr_ts);
	 }
#define REC_AT(i) (ord ? ord[(i)] : &rv->v[(i)])

	 if (g_opt.sample) {
		 for (i = 0; i < VMLOG_REC_MAX; i++) {
			 if (g_sample[i].spec)
				 print_record_line(&g_sample[i]);
			 decoded_record_free(&g_sample[i]);
		 }

		 free(ord);
		 return;
	 }

	 for (i = 0; i < rv->n; i++) {
		 struct decoded_record *r = REC_AT(i);

		 if (!g_streaming)
			 emit_record(r);
		 emit_derived_lifecycle_records(r);
	 }
	 free(ord);
#undef REC_AT
 }

 static const char *layout_kind_name(enum layout_kind k)
 {
	 switch (k) {
	 case L_A0: return "A0";
	 case L_A1: return "A1";
	 case L_A2: return "A2";
	 case L_A3: return "A3";
	 case L_A4: return "A4";
	 case L_A5: return "A5";
	 case L_A1S1: return "A1S1";
	 case L_A2S1: return "A2S1";
	 case L_A3S1: return "A3S1";
	 case L_A4S1: return "A4S1";
	 case L_A5S1: return "A5S1";
	 case L_A1S2: return "A1S2";
	 case L_A3S2: return "A3S2";
	 case L_A5S2: return "A5S2";
	 case L_A2S3: return "A2S3";
	 case L_A2D1: return "A2D1";
	 case L_A3D1: return "A3D1";
	 case L_C1S1SA16: return "C1S1SA16";
	 case L_A3C1S1SA16: return "A3C1S1SA16";
	 default: return "unknown";
	 }
 }
 
 static void print_check_status(bool layout_ok)
{
    struct layout_check_result r;
    bool ready;
    unsigned i;

    compute_layout_check_result(&r);

    ready = layout_ok &&
            r.covered == VMLOG_REC_MAX &&
            r.holes == 0 &&
            r.bad_id == 0 &&
            r.bad_layout == 0 &&
            r.hist_sum == r.covered;

    fprintf(stderr, "VMLog parser expected layout map: %u records\n\n",
            r.covered);

    for (i = 0; i < VMLOG_REC_MAX; i++) {
        const struct layout_spec *s = &layout_specs[i];

        if (!s->name) {
            fprintf(stderr, "[%03u] <HOLE>\n", i);
            continue;
        }

        fprintf(stderr, "[%03u] %-24s %s\n",
                i,
                s->name,
                layout_kind_name(s->layout));
    }

    fprintf(stderr, "\n");

    if (ready) {
        fprintf(stderr, "READY\n");
        return;
    }

    fprintf(stderr, "NOT READY\n");

    if (!layout_ok)
        fprintf(stderr, "  layout table validation failed\n");
    if (r.covered != VMLOG_REC_MAX)
        fprintf(stderr, "  record_id coverage mismatch: got=%u expected=%u\n",
                r.covered, (unsigned)VMLOG_REC_MAX);
    if (r.holes)
        fprintf(stderr, "  holes: %u\n", r.holes);
    if (r.bad_id)
        fprintf(stderr, "  bad record_id entries: %u\n", r.bad_id);
    if (r.bad_layout)
        fprintf(stderr, "  bad layout enum entries: %u\n", r.bad_layout);
    if (r.hist_sum != r.covered)
        fprintf(stderr, "  internal layout count mismatch: hist_sum=%u covered=%u\n",
                r.hist_sum, r.covered);
}

 static uint64_t read_sysfs_u64(const char *path)
 {
	 FILE *f = fopen(path, "r");
	 unsigned long long v = 0;
 
	 if (!f)
		 return 0;
	 if (fscanf(f, "%llu", &v) != 1)
		 v = 0;
	 fclose(f);
	 return (uint64_t)v;
 }
 
 static void sum_per_vcpu_data_pages(uint64_t *ring_full,
										uint64_t *bounce_pt_probe, uint64_t *xom_read_probe)
 {
	 char path[256];
	 unsigned int i;

	 *ring_full = 0;
	 *bounce_pt_probe = 0;
	 *xom_read_probe = 0;

	 for (i = 0; i < MAX_VCPUS_VIEWER; i++) {
		 uint8_t page[4096];
		 FILE *f;
		 size_t rd;

		 snprintf(path, sizeof(path),
				  "/sys/kernel/debug/kvm/vmlog_per_vcpu_data_page_%u", i);
		 f = fopen(path, "rb");
		 if (!f)
			 continue;
		 rd = fread(page, 1, sizeof(page), f);
		 fclose(f);
		 if (rd < DATA_XOM_READ_PROBE_OFF + 8U)
			 continue;

		 *ring_full += read_le64(page + DATA_RING_FULL_OFF);
		 *bounce_pt_probe += read_le64(page + DATA_BOUNCE_PT_PROBE_OFF);
		 *xom_read_probe += read_le64(page + DATA_XOM_READ_PROBE_OFF);
	 }
 }
 
 static void print_system_meta(void)
{
	uint64_t ring_full, staging_full, bounce_pt_probe, xom_read_probe;

	staging_full = read_sysfs_u64(STAGING_FULL_SYSFS);

	sum_per_vcpu_data_pages(&ring_full, &bounce_pt_probe, &xom_read_probe);

	fprintf(stderr, "VMLog system metadata:\n");
	fprintf(stderr, "  counters:\n");
	fprintf(stderr, "    ingress ring full stalls  : %" PRIu64 "\n", ring_full);
	fprintf(stderr, "    staging ring full stalls    : %" PRIu64 "\n", staging_full);
	fprintf(stderr, "    bounce-PT probe EPT hits     : %" PRIu64 "%s\n", bounce_pt_probe,
			bounce_pt_probe ? "  [ATTACK SIGNAL: guest probing for bounce-PT GPA]" : "");
	fprintf(stderr, "    XOM read-block faults        : %" PRIu64 "%s\n", xom_read_probe,
			xom_read_probe ? "  [ATTACK SIGNAL: guest tried to read the XOM log-gen region]" : "");
}
 
static void print_summary(void)
{
	unsigned i;
	uint64_t layout_broken;
	uint64_t base_total;
	uint64_t base_valid;
	uint64_t body_total;
	uint64_t body_valid;
	uint64_t records_expected;
	uint64_t records_generated;
	uint64_t records_healthy;
	double base_pct;
	double body_valid_pct;
	double generated_pct;
	double health_pct;

	if (!g_opt.summary && !g_opt.debug)
		return;

	layout_broken = g_stats.base_broken + g_stats.body_broken;

	base_total = g_stats.bases_seen + g_stats.unknown_record_id;
	if (g_stats.base_broken > g_stats.bases_seen)
		base_total += g_stats.base_broken - g_stats.bases_seen;

	if (g_stats.base_broken >= g_stats.bases_seen)
		base_valid = 0;
	else
		base_valid = g_stats.bases_seen - g_stats.base_broken;

	base_pct = base_total ?
		(100.0 * (double)base_valid / (double)base_total) :
		100.0;

	body_total = g_stats.body_consumed +
		     g_stats.body_orphan +
		     g_stats.body_missing;

	if (g_stats.body_broken >= g_stats.body_consumed)
		body_valid = 0;
	else
		body_valid = g_stats.body_consumed - g_stats.body_broken;

	body_valid_pct = body_total ?
		(100.0 * (double)body_valid / (double)body_total) :
		100.0;

	records_expected = g_stats.bases_seen;
	if (g_opt.pid_filter_on) {
		if (g_stats.filtered >= records_expected)
			records_expected = 0;
		else
			records_expected -= g_stats.filtered;
	}

	/* physical records only (exclude derived) */
	records_generated = g_stats.records_emitted - g_stats.records_derived;
	generated_pct = records_expected ?
		(100.0 * (double)records_generated / (double)records_expected) :
		100.0;

	if (g_stats.records_unhealthy >= records_generated)
		records_healthy = 0;
	else
		records_healthy = records_generated - g_stats.records_unhealthy;

	health_pct = records_expected ?
		(100.0 * (double)records_healthy / (double)records_expected) :
		100.0;

	fprintf(stderr, "==VMLog parser summary==\n");
	fprintf(stderr, "files: %" PRIu64 "\n", g_stats.files_seen);
	fprintf(stderr, "slots: %" PRIu64 "\n", g_stats.slots_seen);

	fprintf(stderr,
		"base: %" PRIu64 " (valid: %.2f%%, layout_broken: %" PRIu64
		", unknown_record_id: %" PRIu64 ")\n",
		base_total,
		base_pct,
		g_stats.base_broken,
		g_stats.unknown_record_id);

	fprintf(stderr,
		"body: %" PRIu64 " (valid: %.2f%%, layout_broken: %" PRIu64
		", orphan: %" PRIu64 ", missing: %" PRIu64 ")\n",
		body_total,
		body_valid_pct,
		g_stats.body_broken,
		g_stats.body_orphan,
		g_stats.body_missing);

	if (g_opt.pid_filter_on) {
		fprintf(stderr, "filtered_by_pid: %" PRIu64 " (pid filter: %u)\n",
			g_stats.filtered, g_opt.pid_filter);
	}

	fprintf(stderr,
		"record_generated/expected: %" PRIu64 "/%" PRIu64
		" (valid: %.2f%%)\n",
		records_generated,
		records_expected,
		generated_pct);

	fprintf(stderr,
		"record_health: %" PRIu64 "/%" PRIu64
		" (valid: %.2f%%, layout_broken: %" PRIu64
		", unknown_record_id: %" PRIu64 ", body_missing: %" PRIu64
		", body_orphan: %" PRIu64 ")\n",
		records_healthy,
		records_expected,
		health_pct,
		layout_broken,
		g_stats.unknown_record_id,
		g_stats.body_missing,
		g_stats.body_orphan);

	fprintf(stderr,
		"layout_broken: %" PRIu64 " (base_broken: %" PRIu64
		", body_broken: %" PRIu64 ")\n",
		layout_broken,
		g_stats.base_broken,
		g_stats.body_broken);

	fprintf(stderr, "unknown_record_id: %" PRIu64 "\n",
		g_stats.unknown_record_id);
	fprintf(stderr, "body_missing: %" PRIu64 "\n", g_stats.body_missing);
	fprintf(stderr, "body_orphan: %" PRIu64 "\n", g_stats.body_orphan);
	if (g_streaming)
		fprintf(stderr, "seq: gaps %" PRIu64 " (%" PRIu64 " slots lost), duplicates %" PRIu64
			", out of order %" PRIu64 ", damaged %" PRIu64 "\n",
			g_stats.seq_gaps, g_stats.seq_missing, g_stats.seq_dup, g_stats.seq_backward,
			g_stats.seq_wild);
	else
		fprintf(stderr, "seq: not checked (%s)\n",
			g_stream_allowed ? "raw log layout" : "more than one input file");

	fprintf(stderr, "==others==\n");
	fprintf(stderr,
		"derived_records: %" PRIu64
		" (birth: %" PRIu64 ", thread_birth: %" PRIu64 ", exec_rebirth: %" PRIu64 ")\n",
		g_stats.records_derived,
		g_stats.derived_birth,
		g_stats.derived_thread_birth,
		g_stats.derived_exec_rebirth);

	if (g_opt.debug && g_nerrs) {
		fprintf(stderr, "VMLog parser error buckets:\n");
		for (i = 0; i < g_nerrs; i++) {
			fprintf(stderr,
				"  kind=%s rid=%u vcpu=%u tid=%u first_seq=%" PRIu64
				" first_slot=%" PRIu64 " count=%" PRIu64 "\n",
				g_errs[i].kind,
				g_errs[i].record_id,
				g_errs[i].vcpu,
				g_errs[i].tid,
				g_errs[i].first_seq56,
				g_errs[i].first_slot,
				g_errs[i].count);
		}
	}
}

 /* ============================================================
  * 13. CLI / main
  * ============================================================ */
 
 static void usage(const char *prog)
 {
	 fprintf(stderr,
			 "usage: %s [options] [log_a [log_b ...]]\n"
			 "  (no files = newest vm0_aN+vm0_bN pair or vm0_sN single in /var/tmp/vmlog)\n"
			 "options:\n"
			 "  -check              validate ABI/layout table and exit\n"
			 "  -summary            print decode summary (default)\n"
			 "  -meta               print VMLog system metadata (stall counters)\n"
			 "  -all                print all decoded logical records, in file order\n"
			 "                      (each vCPU's in time order; for one time order: | sort -s -k3,3g)\n"
			 "  -sample             print latest decoded record for each record_id\n"
			 "  -debug              print only failed/suspicious records and debug buckets\n"
			 "  -pid PID            filter emitted records by pid\n"
			 "  -tsc-khz N          guest TSC frequency in kHz\n",
			 prog);
 }

 #define VMLOG_DEFAULT_DIR "/var/tmp/vmlog"   /* the flusher's default log_dir */

 static int file_exists_regular(const char *path)
 {
	 struct stat st;

	 return stat(path, &st) == 0 && S_ISREG(st.st_mode);
 }

 /*
  * Scan VMLOG_DEFAULT_DIR for vm0_aN.log / vm0_bN.log pairs.
  * Returns the largest N where both files exist, or -ENOENT.
  */
 static int find_latest_vm0_pair(char *out_a, size_t out_a_sz,
				 char *out_b, size_t out_b_sz)
 {
	 DIR *dir;
	 struct dirent *de;
	 int best = -1;

	 dir = opendir(VMLOG_DEFAULT_DIR);
	 if (!dir)
		 return -errno;

	 while ((de = readdir(dir)) != NULL) {
		 int n;
		 char tail;
		 char a[PATH_MAX];
		 char b[PATH_MAX];

		 if (sscanf(de->d_name, "vm0_a%d.log%c", &n, &tail) != 1 &&
		     sscanf(de->d_name, "vm0_b%d.log%c", &n, &tail) != 1)
			 continue;

		 if (n < 0)
			 continue;

		 snprintf(a, sizeof(a), "%s/vm0_a%d.log", VMLOG_DEFAULT_DIR, n);
		 snprintf(b, sizeof(b), "%s/vm0_b%d.log", VMLOG_DEFAULT_DIR, n);

		 if (file_exists_regular(a) && file_exists_regular(b) && n > best)
			 best = n;
	 }

	 closedir(dir);

	 if (best < 0)
		 return -ENOENT;

	 snprintf(out_a, out_a_sz, "%s/vm0_a%d.log", VMLOG_DEFAULT_DIR, best);
	 snprintf(out_b, out_b_sz, "%s/vm0_b%d.log", VMLOG_DEFAULT_DIR, best);
	 return best;
 }

 static time_t file_mtime_or_zero(const char *path)
 {
	 struct stat st;

	 return stat(path, &st) == 0 ? st.st_mtime : (time_t)0;
 }

 /*
  * Scan VMLOG_DEFAULT_DIR for vm0_sN.log — the single-file layout this
  * flusher writes (one appender, one file, no A/B swap).
  * Returns the largest N, or -ENOENT.  Kept separate from the pair scan because
  * the two layouts must never be mixed into one record stream.
  */
 static int find_latest_vm0_single(char *out_s, size_t out_s_sz)
 {
	 DIR *dir;
	 struct dirent *de;
	 int best = -1;

	 dir = opendir(VMLOG_DEFAULT_DIR);
	 if (!dir)
		 return -errno;

	 while ((de = readdir(dir)) != NULL) {
		 int n;
		 char tail;
		 char f[PATH_MAX];

		 if (sscanf(de->d_name, "vm0_s%d.log%c", &n, &tail) != 1)
			 continue;
		 if (n < 0)
			 continue;

		 snprintf(f, sizeof(f), "%s/vm0_s%d.log", VMLOG_DEFAULT_DIR, n);
		 if (file_exists_regular(f) && n > best)
			 best = n;
	 }

	 closedir(dir);

	 if (best < 0)
		 return -ENOENT;

	 snprintf(out_s, out_s_sz, "%s/vm0_s%d.log", VMLOG_DEFAULT_DIR, best);
	 return best;
 }

 static bool parse_u64_arg(const char *s, uint64_t *out)
 {
	 char *end = NULL;
	 unsigned long long v;
 
	 errno = 0;
	 v = strtoull(s, &end, 0);
	 if (errno || !end || *end)
		 return false;
	 *out = (uint64_t)v;
	 return true;
 }
 
 /* Slots in a log file, from its headers alone; *compressed tells the format. */
 static uint64_t file_slot_estimate(const char *path, bool *compressed)
 {
	 uint8_t meta[DISK_META_SIZE], hdr[VMLOG_ZFRAME_HDR_SIZE];
	 uint64_t n = 0;
	 FILE *fp = fopen(path, "rb");

	 *compressed = false;
	 if (!fp)
		 return 0;
	 if (fread(meta, 1, sizeof(meta), fp) != sizeof(meta)) {
		 fclose(fp);
		 return 0;
	 }
	 if (memcmp(meta, VMLOG_ZSTD_FILE_MAGIC, VMLOG_ZSTD_FILE_MAGIC_SIZE) == 0) {
		 *compressed = true;
		 if (fseeko(fp, (off_t)VMLOG_ZSTD_FILE_MAGIC_SIZE, SEEK_SET) == 0) {
			 while (fread(hdr, 1, sizeof(hdr), fp) == sizeof(hdr) &&
				read_le32(hdr + VMLOG_ZFRAME_OFF_MAGIC) == VMLOG_ZFRAME_MAGIC) {
				 n += read_le32(hdr + VMLOG_ZFRAME_OFF_RAW_LEN) / SLOT_SIZE;
				 if (fseeko(fp, (off_t)read_le32(hdr + VMLOG_ZFRAME_OFF_COMP_LEN), SEEK_CUR) < 0)
					 break;
			 }
		 }
	 } else {
		 off_t size;

		 n = read_le64(meta);           /* written_slots */
		 /* A count the file cannot hold is the reader's error to report. */
		 if (fseeko(fp, 0, SEEK_END) == 0 && (size = ftello(fp)) >= DISK_META_SIZE &&
		     n > (uint64_t)(size - DISK_META_SIZE) / SLOT_SIZE)
			 n = 0;
	 }
	 fclose(fp);
	 return n;
 }

 /* One compressed file is read as a stream, in fixed memory. Anything else
  * (several files, or the raw layout) is loaded whole: refuse up front if
  * it cannot fit, rather than let the system run out of memory. */
 static bool whole_load_fits(char *const *paths, int n)
 {
	 uint64_t slots = 0, need, avail_kb = 0;
	 bool compressed = false;
	 char line[128];
	 FILE *mi;
	 int i;

	 for (i = 0; i < n; i++)
		 slots += file_slot_estimate(paths[i], &compressed);
	 if (n == 1 && compressed)
		 return true;

	 mi = fopen("/proc/meminfo", "r");
	 while (mi && fgets(line, sizeof(line), mi)) {
		 if (sscanf(line, "MemAvailable: %" SCNu64 " kB", &avail_kb) == 1)
			 break;
	 }
	 if (mi)
		 fclose(mi);
	 if (!avail_kb)
		 return true;                   /* cannot tell; go ahead */

	 need = slots * (uint64_t)(sizeof(slot_t) + sizeof(slot_t *));
	 if (need / 1024U <= avail_kb)
		 return true;
	 fprintf(stderr,
		 "parser: %d file(s), %" PRIu64 " slots: loading them together needs about %" PRIu64
		 " MB, and %" PRIu64 " MB is available.\n"
		 "        A single compressed file is read in fixed memory; pass the files one at a time.\n",
		 n, slots, need >> 20, avail_kb >> 10);
	 return false;
 }

 /* Records print their time relative to the earliest record (g_ts0). The
  * whole-file decoder knows it before printing; the stream does not, so
  * -all and -debug read a compressed file twice, first without output. */
 static void stream_prepass_ts0(const char *path)
 {
	 struct parser_options saved = g_opt;
	 slot_vec_t sv = {0};
	 bool ok;

	 if (!g_stream_allowed)
		 return;
	 g_opt.show_all = g_opt.debug = g_opt.sample = false;
	 g_opt.pid_filter_on = false;
	 g_prepass = true;
	 fflush(stderr);
	 int saved_err = dup(STDERR_FILENO), null_fd = open("/dev/null", O_WRONLY);

	 if (saved_err >= 0 && null_fd >= 0)
		 dup2(null_fd, STDERR_FILENO);
	 ok = read_slots_from_file(&sv, path, 0);
	 if (ok && g_streaming)
		 stream_finish();
	 else
		 g_ts0 = UINT64_MAX;      /* the whole-file path finds it itself */
	 g_prepass = false;
	 fflush(stderr);
	 if (saved_err >= 0 && null_fd >= 0)
		 dup2(saved_err, STDERR_FILENO);
	 if (saved_err >= 0)
		 close(saved_err);
	 if (null_fd >= 0)
		 close(null_fd);
	 memset(g_clone_state, 0, sizeof(g_clone_state));
	 record_vec_free(g_stream_out);
	 slot_vec_free(&sv);
	 memset(&g_stats, 0, sizeof(g_stats));
	 g_stream_global = 0;
	 g_streaming = false;
	 g_opt = saved;
 }

 int main(int argc, char **argv)
 {
	 slot_vec_t sv = {0};
	 static struct record_vec records;   /* g_stream_out points here */
	 int argi;
	 unsigned file_index = 0;
	 bool ok;
	 char auto_a[PATH_MAX];
	 char auto_b[PATH_MAX];
 
	 for (argi = 1; argi < argc; argi++) {
		 if (!strcmp(argv[argi], "-check")) {
			 g_opt.check_only = true;
		 } else if (!strcmp(argv[argi], "-summary")) {
			 g_opt.summary = true;
		 } else if (!strcmp(argv[argi], "-meta")) {
			 g_opt.meta = true;
		 } else if (!strcmp(argv[argi], "-all")) {
			 g_opt.show_all = true;
		 } else if (!strcmp(argv[argi], "-sample")) {
			 g_opt.sample = true;
		 } else if (!strcmp(argv[argi], "-debug")) {
			 g_opt.debug = true;
		 } else if (!strcmp(argv[argi], "-pid")) {
			 uint64_t v;
			 if (++argi >= argc || !parse_u64_arg(argv[argi], &v) || v > UINT32_MAX) {
				 usage(argv[0]);
				 return 2;
			 }
			 g_opt.pid_filter_on = true;
			 g_opt.pid_filter = (uint32_t)v;
		 } else if (!strcmp(argv[argi], "-tsc-khz")) {
			 uint64_t v;
			 if (++argi >= argc || !parse_u64_arg(argv[argi], &v) || v == 0) {
				 usage(argv[0]);
				 return 2;
			 }
			 g_tsc_khz = v;
		 } else if (argv[argi][0] == '-') {
			 usage(argv[0]);
			 return 2;
		 } else {
			 break;
		 }
	 }
 
	 ok = validate_layout_table();
	 g_stream_out = &records;
 
	 if (g_opt.check_only) {
		 print_check_status(ok);
		 return ok ? 0 : 2;
	 }
 
	 if (!ok)
		 return 2;
 
	 if (argi >= argc) {
		 if (g_opt.meta) {
			 print_system_meta();
			 return 0;
		 }

		 {
			 /* The decoder handles two on-disk layouts: an A/B pair
			  * (vm0_aN + vm0_bN) and the single file this flusher
			  * writes (vm0_sN).  Detect which is present instead of
			  * making the operator pair a parser build with a log
			  * layout by hand — getting that wrong yields a silently
			  * wrong parse, not an error. */
			 char auto_s[PATH_MAX];
			 int np = find_latest_vm0_pair(auto_a, sizeof(auto_a),
						       auto_b, sizeof(auto_b));
			 int ns = find_latest_vm0_single(auto_s, sizeof(auto_s));
			 bool use_single;

			 if (np < 0 && ns < 0) {
				 fprintf(stderr,
					 "parser: no default logs found in %s "
					 "(looking for vm0_aN.log + vm0_bN.log pairs, "
					 "or vm0_sN.log single-bank)\n",
					 VMLOG_DEFAULT_DIR);
				 usage(argv[0]);
				 return 2;
			 }
			 if (np >= 0 && ns >= 0) {
				 /* Both layouts present — an A/B experiment left
				  * one behind.  Pick the newer run but say so; a
				  * silent choice here is how you end up comparing
				  * the wrong two things. */
				 use_single = file_mtime_or_zero(auto_s) >
					      file_mtime_or_zero(auto_a);
				 fprintf(stderr,
					 "parser: WARNING both layouts present in %s "
					 "(pair N=%d and single N=%d). Using the newer "
					 "(%s). Pass files explicitly to override.\n",
					 VMLOG_DEFAULT_DIR, np, ns,
					 use_single ? "single" : "pair");
			 } else {
				 use_single = (ns >= 0);
			 }

			 g_stream_allowed = use_single;
			 if (use_single && (g_opt.show_all || g_opt.debug))
				 stream_prepass_ts0(auto_s);
			 if (use_single) {
				 fprintf(stderr,
					 "parser: auto-selected single-bank N=%d:\n  %s\n",
					 ns, auto_s);
				 if (!whole_load_fits(&(char *){ auto_s }, 1))
					 return 1;
				 if (!read_slots_from_file(&sv, auto_s, file_index++)) {
					 slot_vec_free(&sv);
					 return 1;
				 }
			 } else {
				 char *pair[2] = { auto_a, auto_b };

				 fprintf(stderr,
					 "parser: auto-selected A/B pair N=%d:\n  %s\n  %s\n",
					 np, auto_a, auto_b);
				 if (!whole_load_fits(pair, 2))
					 return 1;
				 if (!read_slots_from_file(&sv, auto_a, file_index++)) {
					 slot_vec_free(&sv);
					 return 1;
				 }
				 if (!read_slots_from_file(&sv, auto_b, file_index++)) {
					 slot_vec_free(&sv);
					 return 1;
				 }
			 }
		 }
	 } else {
		 g_stream_allowed = (argc - argi == 1);
		 if (!whole_load_fits(argv + argi, argc - argi))
			 return 1;
		 if (g_stream_allowed && (g_opt.show_all || g_opt.debug))
			 stream_prepass_ts0(argv[argi]);
		 for (; argi < argc; argi++) {
			 if (!read_slots_from_file(&sv, argv[argi], file_index++)) {
				 slot_vec_free(&sv);
				 return 1;
			 }
		 }
	 }
 
	 if (g_streaming ? !stream_finish() : !dispatch_slots(&sv, &records)) {
		 record_vec_free(&records);
		 slot_vec_free(&sv);
		 return 1;
	 }
 
	 emit_records_sorted(&records);
	 print_summary();
	 if (g_opt.meta)
		 print_system_meta();
 
	 record_vec_free(&records);
	 slot_vec_free(&sv);
	 return 0;
 }
 