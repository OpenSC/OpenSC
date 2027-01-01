/*
 * entersafe-mscp.c: Unit tests for the EnterSafe/ePass2003 MSCP parsers
 *
 * Copyright (C) 2026  Manoel Neto <manoelneto@ufc.br>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#include "torture.h"
/* sc.c brings in set_string() and friends, which libopensc does not export;
 * same approach as simpletlv.c. sc.c must come first: pkcs15-entersafe-mscp.c
 * calls set_string(), and clang-format would otherwise alphabetize the two
 * and break that. */
// clang-format off
#include "libopensc/sc.c"
#include "libopensc/pkcs15-entersafe-mscp.c"
#include "libopensc/card-epass2003.c"
// clang-format on

/*
 * These parsers consume data supplied verbatim by the card, i.e. hostile
 * input. Every test below feeds them a hand-built fixture; none of them
 * touches a reader.
 */

static void
put_le32(u8 *p, unsigned int v)
{
	p[0] = (u8)(v & 0xff);
	p[1] = (u8)((v >> 8) & 0xff);
	p[2] = (u8)((v >> 16) & 0xff);
	p[3] = (u8)((v >> 24) & 0xff);
}

/* Append one (type, len, value) triple; returns bytes written. */
static size_t
put_attr(u8 *p, CK_ATTRIBUTE_TYPE type, unsigned int len, u8 fill)
{
	put_le32(p, (unsigned int)type);
	put_le32(p + 4, len);
	memset(p + 8, fill, len);
	return 8 + (size_t)len;
}

/* es_parse_p11_attrs() */

static void
torture_mscp_attrs_wellformed(void **state)
{
	u8 buf[64];
	size_t n = 0;
	struct es_p11_attr *attrs = NULL;
	size_t nattrs = 0;

	n += put_attr(buf + n, CKA_ID, 2, 0xAB);
	n += put_attr(buf + n, CKA_VALUE, 4, 0xCD);

	assert_int_equal(es_parse_p11_attrs(buf, n, &attrs, &nattrs), SC_SUCCESS);
	assert_int_equal(nattrs, 2);
	assert_int_equal(attrs[0].type, CKA_ID);
	assert_int_equal(attrs[0].len, 2);
	assert_ptr_equal(attrs[0].value, buf + 8);
	assert_int_equal(attrs[1].type, CKA_VALUE);
	assert_int_equal(attrs[1].len, 4);
	assert_ptr_equal(attrs[1].value, buf + 8 + 2 + 8);
	free(attrs);
}

/* An attribute whose value ends exactly at the end of the buffer is valid. */
static void
torture_mscp_attrs_exact_fit(void **state)
{
	u8 buf[16];
	struct es_p11_attr *attrs = NULL;
	size_t nattrs = 0;

	put_attr(buf, CKA_VALUE, 8, 0x11);

	assert_int_equal(es_parse_p11_attrs(buf, sizeof buf, &attrs, &nattrs), SC_SUCCESS);
	assert_int_equal(nattrs, 1);
	assert_int_equal(attrs[1 - 1].len, 8);
	free(attrs);
}

/*
 * Regression guard for the 32-bit length wrap: a hostile alen near
 * UINT32_MAX made "pos + 8 + alen > len" wrap where size_t is 32 bit wide,
 * so the bounds check passed and attrs[].value pointed far past buf.
 * The saturated form "alen > len - pos - 8" cannot wrap.
 *
 * NOTE: on a 64-bit host both forms reject this input, because (size_t)alen
 * widens to 64 bit. This test therefore only guards against the check being
 * dropped or loosened; the wrap itself reproduces on a 32-bit build.
 */
static void
torture_mscp_attrs_huge_len_first(void **state)
{
	u8 buf[64];
	struct es_p11_attr *attrs = NULL;
	size_t nattrs = 0;

	memset(buf, 0, sizeof buf);
	put_le32(buf, (unsigned int)CKA_VALUE);
	put_le32(buf + 4, 0xFFFFFFF9u); /* 0 + 8 + alen wraps to 1 in 32 bit */

	assert_int_equal(es_parse_p11_attrs(buf, sizeof buf, &attrs, &nattrs),
			SC_ERROR_INVALID_DATA);
	assert_null(attrs);
}

/* A hostile length after a valid attribute truncates the stream instead of
 * publishing an out-of-bounds value pointer. */
static void
torture_mscp_attrs_huge_len_trailing(void **state)
{
	u8 buf[64];
	size_t n = 0;
	struct es_p11_attr *attrs = NULL;
	size_t nattrs = 0;

	memset(buf, 0, sizeof buf);
	n += put_attr(buf + n, CKA_ID, 2, 0xAB);
	put_le32(buf + n, (unsigned int)CKA_VALUE);
	put_le32(buf + n + 4, 0x80000000u);

	assert_int_equal(es_parse_p11_attrs(buf, sizeof buf, &attrs, &nattrs), SC_SUCCESS);
	assert_int_equal(nattrs, 1);
	assert_int_equal(attrs[0].type, CKA_ID);
	/* value + len must stay inside buf */
	assert_true(attrs[0].value + attrs[0].len <= buf + sizeof buf);
	free(attrs);
}

/* alen just past the end is rejected too (no off-by-one). */
static void
torture_mscp_attrs_one_past_end(void **state)
{
	u8 buf[16];
	struct es_p11_attr *attrs = NULL;
	size_t nattrs = 0;

	memset(buf, 0, sizeof buf);
	put_le32(buf, (unsigned int)CKA_VALUE);
	put_le32(buf + 4, 9); /* 8 + 9 = 17 > 16 */

	assert_int_equal(es_parse_p11_attrs(buf, sizeof buf, &attrs, &nattrs),
			SC_ERROR_INVALID_DATA);
	assert_null(attrs);
}

static void
torture_mscp_attrs_truncated_header(void **state)
{
	u8 buf[7] = {0};
	struct es_p11_attr *attrs = NULL;
	size_t nattrs = 0;

	assert_int_equal(es_parse_p11_attrs(buf, sizeof buf, &attrs, &nattrs),
			SC_ERROR_INVALID_DATA);
	assert_null(attrs);
}

/* es_name_is() */

/*
 * Regression guard: matching only the 4 character prefix also accepted names
 * such as "certificate.bak", which would then be parsed as an object.
 */
static void
torture_mscp_name_is(void **state)
{
	assert_int_equal(es_name_is("cert0001", "cert"), 1);
	assert_int_equal(es_name_is("pubk0003", "pubk"), 1);
	assert_int_equal(es_name_is("prvk9999", "prvk"), 1);

	assert_int_equal(es_name_is("certificate.bak", "cert"), 0);
	assert_int_equal(es_name_is("cert", "cert"), 0);      /* too short */
	assert_int_equal(es_name_is("cert000", "cert"), 0);   /* 7 chars */
	assert_int_equal(es_name_is("cert00011", "cert"), 0); /* 9 chars */
	assert_int_equal(es_name_is("certABCD", "cert"), 0);  /* not digits */
	assert_int_equal(es_name_is("cert 001", "cert"), 0);
	assert_int_equal(es_name_is("cmapfile", "cert"), 0);
	assert_int_equal(es_name_is("pubk0001", "prvk"), 0);
	assert_int_equal(es_name_is("", "cert"), 0);
}

/* es_parse_index() */

static void
put_index_rec(u8 *rec, unsigned int fid, const char *dirname,
		const char *filename, unsigned int size_used)
{
	memset(rec, 0, ES_MSCP_INDEX_RECLEN);
	rec[0] = (u8)(fid & 0xff);
	rec[1] = (u8)(fid >> 8);
	memcpy(rec + 0x02, dirname, strlen(dirname) > 10 ? 10 : strlen(dirname));
	memcpy(rec + 0x0C, filename, strlen(filename) > 13 ? 13 : strlen(filename));
	rec[0x1A] = (u8)(size_used & 0xff);
	rec[0x1B] = (u8)(size_used >> 8);
}

static void
torture_mscp_index_basic(void **state)
{
	u8 buf[ES_MSCP_INDEX_RECLEN * 4];
	struct es_mscp_entry *entries = NULL;
	size_t count = 0;

	put_index_rec(buf + 0 * ES_MSCP_INDEX_RECLEN, 0xFFFF, "mscp", "dirlabel", 10);
	put_index_rec(buf + 1 * ES_MSCP_INDEX_RECLEN, 0x6F02, "mscp", "cert0001", 900);
	put_index_rec(buf + 2 * ES_MSCP_INDEX_RECLEN, 0x0000, "", "", 0);
	put_index_rec(buf + 3 * ES_MSCP_INDEX_RECLEN, 0x6F03, "mscp", "prvk0001", 64);

	assert_int_equal(es_parse_index(buf, sizeof buf, &entries, &count), SC_SUCCESS);
	assert_int_equal(count, 2);
	assert_int_equal(entries[0].fid, 0x6F02);
	assert_string_equal(entries[0].filename, "cert0001");
	assert_int_equal(entries[0].size_used, 900);
	assert_int_equal(entries[1].fid, 0x6F03);
	assert_string_equal(entries[1].filename, "prvk0001");
	assert_non_null(es_find_entry(entries, count, "prvk0001"));
	assert_null(es_find_entry(entries, count, "prvk0002"));
	free(entries);
}

/* A trailing partial record must not be parsed. */
static void
torture_mscp_index_partial_record(void **state)
{
	u8 buf[ES_MSCP_INDEX_RECLEN + 7];
	struct es_mscp_entry *entries = NULL;
	size_t count = 0;

	memset(buf, 0xAA, sizeof buf);
	put_index_rec(buf, 0x6F02, "mscp", "cert0001", 900);

	assert_int_equal(es_parse_index(buf, sizeof buf, &entries, &count), SC_SUCCESS);
	assert_int_equal(count, 1);
	free(entries);
}

static void
torture_mscp_index_too_short(void **state)
{
	u8 buf[ES_MSCP_INDEX_RECLEN - 1] = {0};
	struct es_mscp_entry *entries = NULL;
	size_t count = 0;

	assert_int_equal(es_parse_index(buf, sizeof buf, &entries, &count),
			SC_ERROR_INVALID_DATA);
}

/* es_parse_containermap() */

static void
torture_mscp_containermap(void **state)
{
	u8 buf[ES_MSCP_CMAP_HEADER_LEN + ES_MSCP_CMAP_RECORD_LEN * 3];
	struct es_containers cm;
	unsigned int priv = 0, pub = 0;

	memset(buf, 0, sizeof buf);
	put_le32(buf + ES_MSCP_CMAP_HEADER_LEN, 0xA020);
	put_le32(buf + ES_MSCP_CMAP_HEADER_LEN + 4, 0x8020);
	put_le32(buf + ES_MSCP_CMAP_HEADER_LEN + ES_MSCP_CMAP_RECORD_LEN, 0xA040);
	put_le32(buf + ES_MSCP_CMAP_HEADER_LEN + ES_MSCP_CMAP_RECORD_LEN + 4, 0x8040);
	/* third record left zeroed: ends the list */

	es_parse_containermap(buf, sizeof buf, &cm);
	assert_int_equal(cm.n, 2);
	assert_int_equal(cm.c[0].priv_handle, 0xA020);
	assert_int_equal(cm.c[1].pub_handle, 0x8040);

	assert_int_equal(es_container_priv_for_pub(&cm, 0x8040, &priv), 1);
	assert_int_equal(priv, 0xA040);
	assert_int_equal(es_container_priv_for_pub(&cm, 0x8099, &priv), 0);

	assert_int_equal(es_container_pub_for_priv_low(&cm, 0x20, &pub), 1);
	assert_int_equal(pub, 0x8020);
}

/* A containermap shorter than its header must yield nothing, not garbage. */
static void
torture_mscp_containermap_short(void **state)
{
	u8 buf[ES_MSCP_CMAP_HEADER_LEN - 1] = {0};
	struct es_containers cm;

	es_parse_containermap(buf, sizeof buf, &cm);
	assert_int_equal(cm.n, 0);
}

/* es_priv_handle_usable() / es_container_has_priv() */

/*
 * Regression guard: the generic layer carries one key reference byte and the
 * driver rebuilds 0xA000 | byte, so 0xA120 would come back as 0xA020 and sign
 * with a different key. Only 0xA020..0xA0FF round-trips.
 */
static void
torture_mscp_priv_handle_range(void **state)
{
	assert_int_equal(es_priv_handle_usable(0xA020), 1);
	assert_int_equal(es_priv_handle_usable(0xA060), 1);
	assert_int_equal(es_priv_handle_usable(0xA0FF), 1);

	assert_int_equal(es_priv_handle_usable(0xA01F), 0); /* below the base */
	assert_int_equal(es_priv_handle_usable(0xA100), 0); /* aliases 0xA000 */
	assert_int_equal(es_priv_handle_usable(0xA120), 0); /* aliases 0xA020 */
	assert_int_equal(es_priv_handle_usable(0xAFFF), 0);
	assert_int_equal(es_priv_handle_usable(0x8020), 0); /* a public handle */
	assert_int_equal(es_priv_handle_usable(0), 0);
}

static void
torture_mscp_container_has_priv(void **state)
{
	struct es_containers cm;

	cm.n = 2;
	cm.c[0].priv_handle = 0xA020;
	cm.c[0].pub_handle = 0x8020;
	cm.c[1].priv_handle = 0xA040;
	cm.c[1].pub_handle = 0x8040;

	assert_int_equal(es_container_has_priv(&cm, 0xA040), 1);
	assert_int_equal(es_container_has_priv(&cm, 0xA060), 0);

	cm.n = 0;
	assert_int_equal(es_container_has_priv(&cm, 0xA020), 0);
}

/* es_strip_leading_zeros() */

static void
torture_mscp_strip_leading_zeros(void **state)
{
	static const u8 padded[] = {0x00, 0xC3, 0x5A};
	static const u8 zeros[] = {0x00, 0x00, 0x00};
	const u8 *p = padded;
	size_t len = sizeof padded;

	es_strip_leading_zeros(&p, &len);
	assert_int_equal(len, 2);
	assert_ptr_equal(p, padded + 1);

	/* an all-zero value keeps one byte, it never empties */
	p = zeros;
	len = sizeof zeros;
	es_strip_leading_zeros(&p, &len);
	assert_int_equal(len, 1);
}

/* es_modulus_bytes() */

/*
 * Regression guard: CKA_MODULUS arrives with the leading zero byte of its
 * two's complement form, so a 2048 bit key is stored as 257 bytes. Using the
 * raw attribute length reported modulus_length = 2056 bit.
 */
static void
torture_mscp_modulus_bytes(void **state)
{
	u8 mod2048[257];
	u8 mod1024[128];

	memset(mod2048, 0xC3, sizeof mod2048);
	mod2048[0] = 0x00; /* padding byte */
	assert_int_equal(es_modulus_bytes(mod2048, sizeof mod2048), 256);
	assert_int_equal(es_modulus_bytes(mod2048, sizeof mod2048) * 8, 2048);

	/* an unpadded modulus is left alone */
	memset(mod1024, 0xC3, sizeof mod1024);
	assert_int_equal(es_modulus_bytes(mod1024, sizeof mod1024) * 8, 1024);

	/* a degenerate all-zero value never collapses to length 0 */
	memset(mod1024, 0, sizeof mod1024);
	assert_int_equal(es_modulus_bytes(mod1024, sizeof mod1024), 1);
}

/* Attribute type numbers written out from the PKCS#11 specification on
 * purpose, independent of the constants the emulator uses. */
#define SPEC_CKA_DECRYPT      0x105U
#define SPEC_CKA_UNWRAP	      0x107U
#define SPEC_CKA_SIGN	      0x108U
#define SPEC_CKA_SIGN_RECOVER 0x109U

static unsigned int
usage_of(unsigned int decrypt, unsigned int unwrap, unsigned int sign, unsigned int sign_recover)
{
	u8 buf[4 * 9];
	size_t n = 0;
	struct es_p11_attr *attrs = NULL;
	size_t nattrs = 0;
	unsigned int usage;

	n += put_attr(buf + n, SPEC_CKA_DECRYPT, 1, (u8)decrypt);
	n += put_attr(buf + n, SPEC_CKA_UNWRAP, 1, (u8)unwrap);
	n += put_attr(buf + n, SPEC_CKA_SIGN, 1, (u8)sign);
	n += put_attr(buf + n, SPEC_CKA_SIGN_RECOVER, 1, (u8)sign_recover);
	assert_int_equal(es_parse_p11_attrs(buf, n, &attrs, &nattrs), SC_SUCCESS);
	usage = es_prkey_usage(attrs, nattrs);
	free(attrs);
	return usage;
}

/* Each flag must be read from its own attribute: a signing key that cannot
 * unwrap still signs, and an unwrap-only key does not. */
static void
torture_mscp_prkey_usage(void **state)
{
	unsigned int all;

	(void)state;
	assert_int_equal(usage_of(0, 0, 1, 0), SC_PKCS15_PRKEY_USAGE_SIGN);
	assert_int_equal(usage_of(0, 1, 0, 0), SC_PKCS15_PRKEY_USAGE_UNWRAP);
	assert_int_equal(usage_of(0, 0, 0, 1), SC_PKCS15_PRKEY_USAGE_SIGNRECOVER);
	assert_int_equal(usage_of(1, 0, 0, 0), SC_PKCS15_PRKEY_USAGE_DECRYPT);
	/* the reference card: all four set */
	all = SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_SIGNRECOVER |
	      SC_PKCS15_PRKEY_USAGE_DECRYPT | SC_PKCS15_PRKEY_USAGE_UNWRAP;
	assert_int_equal(usage_of(1, 1, 1, 1), all);
}

/*
 * es_resolve_ids(): one key pair is a certificate and a public key with the
 * same modulus, plus the private key the containermap pairs with that public
 * key. Whatever ids the card provides, all three must end up with one id.
 */
struct ids_fixture {
	u8 mod_a[4], mod_b[4];
	sc_pkcs15_id_t cert_id, pub_id, prk_id, cert2_id, lone_prk_id;
	struct es_keylike items[3];
	struct es_prkeylike prkeys[2];
	struct es_containers cm;
};

static void
set_id(sc_pkcs15_id_t *id, u8 v)
{
	memset(id, 0, sizeof *id);
	if (v) {
		id->value[0] = v;
		id->len = 1;
	}
}

/* cert_v / pub_v / prk_v: id byte on the card, 0 for none */
static void
ids_setup(struct ids_fixture *f, u8 cert_v, u8 pub_v, u8 prk_v)
{
	memset(f, 0, sizeof *f);
	memcpy(f->mod_a, "\xC1\x01\x02\x03", 4);
	memcpy(f->mod_b, "\xC2\x01\x02\x03", 4);
	set_id(&f->cert_id, cert_v);
	set_id(&f->pub_id, pub_v);
	set_id(&f->prk_id, prk_v);
	f->items[0] = (struct es_keylike){&f->cert_id, f->mod_a, 4, 0};
	f->items[1] = (struct es_keylike){&f->pub_id, f->mod_a, 4, 0x8000};
	f->prkeys[0] = (struct es_prkeylike){&f->prk_id, 0x20};
	f->cm.n = 1;
	f->cm.c[0].priv_handle = 0xA020;
	f->cm.c[0].pub_handle = 0x8000;
}

static void
ids_resolve(struct ids_fixture *f)
{
	es_resolve_ids(NULL, f->items, 2, f->prkeys, 1, &f->cm);
}

static void
assert_same_id(const sc_pkcs15_id_t *a, const sc_pkcs15_id_t *b)
{
	assert_true(a->len > 0);
	assert_true(sc_pkcs15_compare_id(a, b));
}

static void
assert_pair_shares(const struct ids_fixture *f, const sc_pkcs15_id_t *expected)
{
	assert_same_id(&f->cert_id, expected);
	assert_same_id(&f->pub_id, expected);
	assert_same_id(&f->prk_id, expected);
}

/* review issue 1: the public key has no id and gets the certificate's, and
 * the private key must follow it instead of getting a synthetic id */
static void
torture_mscp_ids_cert_only(void **state)
{
	struct ids_fixture f;
	sc_pkcs15_id_t want;

	(void)state;
	ids_setup(&f, 0x11, 0, 0);
	want = f.cert_id;
	ids_resolve(&f);
	assert_pair_shares(&f, &want);
}

static void
torture_mscp_ids_pub_only(void **state)
{
	struct ids_fixture f;
	sc_pkcs15_id_t want;

	(void)state;
	ids_setup(&f, 0, 0x22, 0);
	want = f.pub_id;
	ids_resolve(&f);
	assert_pair_shares(&f, &want);
}

static void
torture_mscp_ids_cert_and_pub(void **state)
{
	struct ids_fixture f;
	sc_pkcs15_id_t want;

	(void)state;
	ids_setup(&f, 0x33, 0x33, 0);
	want = f.pub_id;
	ids_resolve(&f);
	assert_pair_shares(&f, &want);
}

/* review issue 2: nothing has an id; one synthetic id for the whole pair */
static void
torture_mscp_ids_none(void **state)
{
	struct ids_fixture f;

	(void)state;
	ids_setup(&f, 0, 0, 0);
	ids_resolve(&f);
	assert_int_equal(f.cert_id.len, 2);
	assert_int_equal(f.cert_id.value[0], 0xF0);
	assert_pair_shares(&f, &f.cert_id);
}

/* only the private key has an id: it is kept, and the pair takes it */
static void
torture_mscp_ids_prkey_only(void **state)
{
	struct ids_fixture f;
	sc_pkcs15_id_t want;

	(void)state;
	ids_setup(&f, 0, 0, 0x44);
	want = f.prk_id;
	ids_resolve(&f);
	assert_pair_shares(&f, &want);
}

/* ids read from the card are never overwritten, even when they disagree */
static void
torture_mscp_ids_never_overwritten(void **state)
{
	struct ids_fixture f;

	(void)state;
	ids_setup(&f, 0x55, 0x66, 0x77);
	ids_resolve(&f);
	assert_int_equal(f.cert_id.value[0], 0x55);
	assert_int_equal(f.pub_id.value[0], 0x66);
	assert_int_equal(f.prk_id.value[0], 0x77);
}

/* unpaired objects each get their own synthetic id */
static void
torture_mscp_ids_unpaired(void **state)
{
	struct ids_fixture f;

	(void)state;
	ids_setup(&f, 0, 0, 0);
	/* a second certificate with another modulus, and a private key that no
	 * containermap record mentions */
	set_id(&f.cert2_id, 0);
	set_id(&f.lone_prk_id, 0);
	f.items[2] = (struct es_keylike){&f.cert2_id, f.mod_b, 4, 0};
	f.prkeys[1] = (struct es_prkeylike){&f.lone_prk_id, 0x60};
	es_resolve_ids(NULL, f.items, 3, f.prkeys, 2, &f.cm);

	assert_pair_shares(&f, &f.cert_id);
	assert_int_equal(f.cert2_id.len, 2);
	assert_int_equal(f.lone_prk_id.len, 2);
	assert_false(sc_pkcs15_compare_id(&f.cert2_id, &f.cert_id));
	assert_false(sc_pkcs15_compare_id(&f.lone_prk_id, &f.cert_id));
	assert_false(sc_pkcs15_compare_id(&f.lone_prk_id, &f.cert2_id));
}

/* a public key without a vendor handle (pub_handle 0) cannot pair with a
 * private key through the containermap */
static void
torture_mscp_ids_pub_without_handle(void **state)
{
	struct ids_fixture f;

	(void)state;
	ids_setup(&f, 0, 0, 0x44);
	f.items[1].pub_handle = 0;
	ids_resolve(&f);
	assert_int_equal(f.prk_id.value[0], 0x44);
	assert_same_id(&f.cert_id, &f.pub_id);
	assert_false(sc_pkcs15_compare_id(&f.cert_id, &f.prk_id));
}

/* the same objects produce the same synthetic ids on every bind */
static void
torture_mscp_ids_deterministic(void **state)
{
	struct ids_fixture f1, f2;

	(void)state;
	ids_setup(&f1, 0, 0, 0);
	ids_setup(&f2, 0, 0, 0);
	ids_resolve(&f1);
	ids_resolve(&f2);
	assert_true(sc_pkcs15_compare_id(&f1.cert_id, &f2.cert_id));
	assert_true(sc_pkcs15_compare_id(&f1.prk_id, &f2.prk_id));
}

/* Published PKCS#15 objects */

static u8 key_blob[256];
static size_t key_blob_len;

static int
blob_select_file(sc_card_t *card, const sc_path_t *path, sc_file_t **file)
{
	*file = sc_file_new();
	assert_non_null(*file);
	(*file)->size = key_blob_len;
	return SC_SUCCESS;
}

static int
blob_read_binary(sc_card_t *card, unsigned int idx, u8 *buf, size_t count, unsigned long *flags)
{
	assert_true(idx <= key_blob_len && count <= key_blob_len - idx);
	memcpy(buf, key_blob + idx, count);
	return (int)count;
}

static struct sc_pkcs15_card *
setup_p15card(void)
{
	static sc_context_t ctx;
	static struct sc_reader_operations reader_ops;
	static sc_reader_t reader;
	static struct sc_card_operations ops;
	static sc_card_t card;
	struct sc_pkcs15_card *p15card = sc_pkcs15_card_new();

	assert_non_null(p15card);
	reader.ops = &reader_ops;
	ops.select_file = blob_select_file;
	ops.read_binary = blob_read_binary;
	card.ctx = &ctx;
	card.reader = &reader;
	card.ops = &ops;
	card.max_recv_size = 256;
	p15card->card = &card;
	return p15card;
}

/* The key is only found in its DF, so the generic layer has to select it. */
static void
torture_mscp_prkey_path(void **state)
{
	struct sc_pkcs15_card *p15card = setup_p15card();
	struct es_mscp_entry entry = {0x2001, "", "prvk0001", 0};
	struct es_containers cm = {0};
	struct sc_pkcs15_prkey_info *info;
	char path[SC_MAX_PATH_STRING_SIZE];

	key_blob_len = put_attr(key_blob, CKA_MODULUS, 128, 0xC1);
	key_blob_len += put_attr(key_blob + key_blob_len, ES_MSCP_CKA_KEY_HANDLE, 4, 0);
	put_le32(key_blob + key_blob_len - 4, 0xA020);

	assert_int_equal(es_add_prkey(p15card, &entry, 1, &cm, &entry), SC_SUCCESS);
	assert_non_null(p15card->obj_list);
	info = p15card->obj_list->data;
	assert_int_equal(info->key_reference, 0x20);
	assert_int_equal(sc_path_print(path, sizeof path, &info->path), SC_SUCCESS);
	assert_string_equal(path, "3f002003");
	sc_pkcs15_card_free(p15card);
}

/* The driver refuses both operations in MSCP mode. */
static void
torture_mscp_pin_flags(void **state)
{
	struct sc_pkcs15_card *p15card = setup_p15card();
	struct sc_pkcs15_auth_info *info;

	assert_int_equal(es_add_pin(p15card), SC_SUCCESS);
	assert_non_null(p15card->obj_list);
	info = p15card->obj_list->data;
	assert_true(info->attrs.pin.flags & SC_PKCS15_PIN_FLAG_CHANGE_DISABLED);
	assert_true(info->attrs.pin.flags & SC_PKCS15_PIN_FLAG_UNBLOCK_DISABLED);
	sc_pkcs15_card_free(p15card);
}

#if defined(ENABLE_SM) && defined(ENABLE_OPENSSL)
/* PIN and DF handling of card-epass2003.c in MSCP mode */

static char selected_path[SC_MAX_PATH_STRING_SIZE];
static int challenges;

static int
stub_select_file(sc_card_t *card, const sc_path_t *path, sc_file_t **file)
{
	assert_int_equal(sc_path_print(selected_path, sizeof selected_path, path), SC_SUCCESS);
	return SC_SUCCESS;
}

static int
stub_read_binary(sc_card_t *card, unsigned int idx, u8 *buf, size_t count, unsigned long *flags)
{
	assert_int_equal(count, 2);
	memset(buf, 5, count);
	return (int)count;
}

static int
stub_get_challenge(sc_card_t *card, u8 *rnd, size_t len)
{
	challenges++;
	return SC_ERROR_CARD_CMD_FAILED;
}

static void
setup_stub_card(sc_card_t *card, unsigned char mscp_mode)
{
	static sc_context_t ctx;
	static struct sc_reader_operations reader_ops;
	static sc_reader_t reader;
	static struct sc_card_operations ops;
	static epass2003_exdata exdata;

	memset(card, 0, sizeof *card);
	memset(&exdata, 0, sizeof exdata);
	reader.ops = &reader_ops;
	ops.select_file = stub_select_file;
	ops.read_binary = stub_read_binary;
	ops.get_challenge = stub_get_challenge;
	exdata.mscp_mode = mscp_mode;
	card->ctx = &ctx;
	card->reader = &reader;
	card->ops = &ops;
	card->drv_data = &exdata;
	selected_path[0] = '\0';
	challenges = 0;
}

/* Reading the counter must not leave DF 2003, or the next signature fails. */
static void
torture_mscp_maxtries_path(void **state)
{
	sc_card_t card;
	unsigned char maxtries = 0;

	setup_stub_card(&card, 1);
	assert_int_equal(get_external_key_maxtries(&card, &maxtries), SC_SUCCESS);
	assert_string_equal(selected_path, "3f0020039f00");
	assert_int_equal(maxtries, 5);

	setup_stub_card(&card, 0);
	assert_int_equal(get_external_key_maxtries(&card, &maxtries), SC_SUCCESS);
	assert_string_equal(selected_path, "3f0050159f00");
}

static void
torture_mscp_pin_change_refused(void **state)
{
	static const int cmds[] = {SC_PIN_CMD_CHANGE, SC_PIN_CMD_UNBLOCK};
	sc_card_t card;
	size_t i;

	for (i = 0; i < sizeof cmds / sizeof cmds[0]; i++) {
		struct sc_pin_cmd_data data = {0};

		data.cmd = cmds[i];
		data.pin1.data = data.pin2.data = (const u8 *)"12345678";
		data.pin1.len = data.pin2.len = 8;
		setup_stub_card(&card, 1);
		assert_int_equal(epass2003_pin_cmd(&card, &data), SC_ERROR_NOT_SUPPORTED);
		assert_int_equal(challenges, 0);
	}
}

static char sent_fids[64];

/* Every SELECT succeeds and reports a DF. */
static int
df_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	static const u8 fci[] = {0x6F, 0x07, 0x82, 0x01, 0x38, 0x83, 0x02, 0x00, 0x00};
	size_t n = strlen(sent_fids);

	assert_int_equal(apdu->ins, 0xA4);
	assert_int_equal(apdu->datalen, 2);
	assert_true(n + 6 < sizeof sent_fids);
	snprintf(sent_fids + n, sizeof sent_fids - n, "%02X%02X ", apdu->data[0], apdu->data[1]);
	assert_true(apdu->resplen >= sizeof fci);
	memcpy(apdu->resp, fci, sizeof fci);
	apdu->resplen = sizeof fci;
	apdu->sw1 = 0x90;
	apdu->sw2 = 0x00;
	return SC_SUCCESS;
}

static void
reopen_sm(unsigned char mscp_mode, size_t cur_df_len, const char *expected)
{
	static const u8 df[] = {0x3F, 0x00, 0x20, 0x03};
	static struct sc_reader_operations reader_ops;
	sc_card_t card;
	epass2003_exdata *exdata;

	setup_stub_card(&card, mscp_mode);
	reader_ops.transmit = df_transmit;
	card.reader->ops = &reader_ops;
	card.ops->check_sw = epass2003_check_sw;
	card.ops->process_fci = epass2003_process_fci;
	card.max_send_size = 255;
	card.max_recv_size = 256;
	exdata = (epass2003_exdata *)card.drv_data;
	memcpy(exdata->cur_df, df, cur_df_len);
	exdata->cur_df_len = cur_df_len;
	sent_fids[0] = '\0';

	assert_int_equal(epass2003_sm_open(&card), SC_SUCCESS);
	assert_string_equal(sent_fids, expected);
	assert_int_equal(exdata->cur_df_len, cur_df_len);
	assert_memory_equal(exdata->cur_df, df, cur_df_len);
	epass2003_forget_cur_df(&card);
}

/* Another application may have left the card in a different DF. */
static void
torture_mscp_sm_reopen_selects_df(void **state)
{
	reopen_sm(1, 4, "3F00 2003 ");
	/* nothing was selected yet */
	reopen_sm(1, 0, "");
	/* unchanged for the other personalizations */
	reopen_sm(0, 4, "");
}
#endif

int
main(void)
{
	int rc;
	struct CMUnitTest tests[] = {
			/* es_parse_p11_attrs() */
			cmocka_unit_test(torture_mscp_attrs_wellformed),
			cmocka_unit_test(torture_mscp_attrs_exact_fit),
			cmocka_unit_test(torture_mscp_attrs_huge_len_first),
			cmocka_unit_test(torture_mscp_attrs_huge_len_trailing),
			cmocka_unit_test(torture_mscp_attrs_one_past_end),
			cmocka_unit_test(torture_mscp_attrs_truncated_header),
			/* es_name_is() */
			cmocka_unit_test(torture_mscp_name_is),
			/* es_parse_index() */
			cmocka_unit_test(torture_mscp_index_basic),
			cmocka_unit_test(torture_mscp_index_partial_record),
			cmocka_unit_test(torture_mscp_index_too_short),
			/* es_parse_containermap() */
			cmocka_unit_test(torture_mscp_containermap),
			cmocka_unit_test(torture_mscp_containermap_short),
			/* key handle validation */
			cmocka_unit_test(torture_mscp_priv_handle_range),
			cmocka_unit_test(torture_mscp_container_has_priv),
			/* es_strip_leading_zeros() / es_modulus_bytes() */
			cmocka_unit_test(torture_mscp_strip_leading_zeros),
			cmocka_unit_test(torture_mscp_modulus_bytes),
			/* es_prkey_usage() */
			cmocka_unit_test(torture_mscp_prkey_usage),
			/* es_resolve_ids() */
			cmocka_unit_test(torture_mscp_ids_cert_only),
			cmocka_unit_test(torture_mscp_ids_pub_only),
			cmocka_unit_test(torture_mscp_ids_cert_and_pub),
			cmocka_unit_test(torture_mscp_ids_none),
			cmocka_unit_test(torture_mscp_ids_prkey_only),
			cmocka_unit_test(torture_mscp_ids_never_overwritten),
			cmocka_unit_test(torture_mscp_ids_unpaired),
			cmocka_unit_test(torture_mscp_ids_pub_without_handle),
			cmocka_unit_test(torture_mscp_ids_deterministic),
			/* es_add_prkey() / es_add_pin() */
			cmocka_unit_test(torture_mscp_prkey_path),
			cmocka_unit_test(torture_mscp_pin_flags),
#if defined(ENABLE_SM) && defined(ENABLE_OPENSSL)
			/* card-epass2003.c in MSCP mode */
			cmocka_unit_test(torture_mscp_maxtries_path),
			cmocka_unit_test(torture_mscp_pin_change_refused),
			cmocka_unit_test(torture_mscp_sm_reopen_selects_df),
#endif
	};

	rc = cmocka_run_group_tests(tests, NULL, NULL);
	return rc;
}
