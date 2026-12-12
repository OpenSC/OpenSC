/* SPDX-License-Identifier: LGPL-2.1-or-later */
#define CIE_CSCA_FILE "cie-csca.pem"
#include "libopensc/card-cie.c"
#include "torture.h"

/* Synthetic vectors generated independently with PyCryptodome. */
static const u8 key[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};

static void
test_crypto(void **state)
{
	static const u8 ciphertext[] = {
			0xdf, 0x0b, 0x6c, 0x9c, 0x31, 0xcd, 0x0c, 0xe4,
			0xee, 0xb3, 0x0a, 0x81, 0x67, 0x1a, 0x4f, 0x49};
	static const u8 mac[] = {0xf6, 0x26, 0x37, 0x51, 0x80, 0x06, 0xd7, 0x32};
	u8 out[16];

	assert_int_equal(cie_3des_cbc(*state, key, key, sizeof(key), out, 1), SC_SUCCESS);
	assert_memory_equal(out, ciphertext, sizeof(ciphertext));
	assert_int_equal(cie_3des_cbc(*state, key, ciphertext, sizeof(ciphertext), out, 0), SC_SUCCESS);
	assert_memory_equal(out, key, sizeof(key));
	assert_int_equal(cie_mac(*state, key, key, sizeof(key), out), SC_SUCCESS);
	assert_memory_equal(out, mac, sizeof(mac));
}

static void
test_padding(void **state)
{
	u8 buf[16] = {0};
	size_t len = 8;

	(void)state;
	assert_int_equal(cie_iso_pad(buf, &len, sizeof(buf)), SC_SUCCESS);
	assert_int_equal(len, 16);
	assert_int_equal(buf[8], 0x80);
	assert_int_equal(cie_iso_unpad(buf, len, &len), SC_SUCCESS);
	assert_int_equal(len, 8);
	buf[15] = 1;
	assert_int_equal(cie_iso_unpad(buf, sizeof(buf), &len), SC_ERROR_INVALID_DATA);
}

static void
test_tlv(void **state)
{
	static const u8 data[] = {0x7f, 0x21, 0x81, 0x02, 0xaa, 0xbb};
	const u8 *p = data;
	struct cie_tlv tlv;
	size_t i;

	(void)state;
	for (i = 0; i < sizeof(data); i++) {
		assert_int_equal(cie_tlv_next(&p, data + i, &tlv), SC_ERROR_INVALID_ASN1_OBJECT);
		assert_ptr_equal(p, data);
	}
	assert_int_equal(cie_tlv_next(&p, data + sizeof(data), &tlv), SC_SUCCESS);
	assert_int_equal(tlv.tag, 0x7f21);
	assert_int_equal(tlv.len, 2);
}

static void
test_sm_response(void **state)
{
	/* DO 81, DO 99 and retail MAC for SSC = 1. */
	u8 response[] = {0x81, 3, 'a', 'b', 'c', 0x99, 2, 0x90, 0, 0x8e, 8,
			0xaf, 0xad, 0x95, 0x7c, 0x9f, 0x1f, 0x90, 0x74};
	struct cie_priv priv = {0};
	sc_card_t card = {0};
	u8 out[3];
	size_t len;
	unsigned int sw = 0;

	card.ctx = *state;
	card.drv_data = &priv;
	memcpy(priv.mac_key, key, sizeof(key));
	assert_int_equal(cie_sm_decode(&card, response, sizeof(response), out, sizeof(out), &len, &sw), SC_SUCCESS);
	assert_int_equal(sw, 0x9000);
	assert_int_equal(len, 3);
	assert_memory_equal(out, "abc", 3);

	memset(priv.ssc, 0, sizeof(priv.ssc));
	response[sizeof(response) - 1] ^= 1;
	memset(out, 0, sizeof(out));
	sw = 0;
	assert_int_equal(cie_sm_decode(&card, response, sizeof(response), out, sizeof(out), &len, &sw), SC_ERROR_SM);
	assert_int_equal(sw, 0);
	assert_int_equal(len, 0);
	assert_memory_equal(out, "\0\0\0", 3);
}

#ifndef OPENSSL_NO_CMS
static void
test_lds_groups(void **state)
{
	/* Version 0, SHA-256, four groups with synthetic 32-byte digests. */
	static const u8 ids[] = {0x1b, 0xa2, 0xa3, 0xa4};
	u8 lds[22 + 4 * 39] = {
			0x30, 0x81, 175, 2, 1, 0, 0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1,
			0x30, 0x81, 156};
	struct cie_sod sod = {0};
	u8 *group = lds + 22;
	size_t i;

	(void)state;
	for (i = 0; i < sizeof(ids); i++, group += 39) {
		memcpy(group, "\x30\x25\x02\x01\x00\x04\x20", 7);
		group[4] = ids[i];
	}
	assert_int_equal(cie_parse_lds(&sod, lds, sizeof(lds)), SC_SUCCESS);
	lds[22 + 4] = 0xa2; /* duplicate */
	assert_int_equal(cie_parse_lds(&sod, lds, sizeof(lds)), SC_ERROR_INVALID_DATA);
	lds[22 + 4] = 0x1c; /* missing DH group */
	assert_int_equal(cie_parse_lds(&sod, lds, sizeof(lds)), SC_ERROR_INVALID_DATA);
}
#endif

static void
test_gemalto_atr(void **state)
{
	static const u8 contact[] = {0x3b, 0x7f, 0x94, 0, 0, 0x80, 0x31, 0x80, 0x65, 0xb0,
			0x85, 3, 0, 0xef, 0x12, 0x0f, 0xff, 0x82, 0x90, 0};
	static const u8 cie[] = {0x3b, 0x8f, 0x80, 1, 0x80, 0x31, 0x80, 0x65, 0xb0,
			0x85, 4, 0, 0x11, 0x12, 0x0f, 0xff, 0x82, 0x90, 0, 0x8a};
	static const u8 cie2[] = {0x3b, 0x8f, 0x80, 1, 0x80, 0x31, 0x80, 0x65, 0xb0,
			0x85, 3, 0, 0xef, 0x12, 0x0f, 0xff, 0x82, 0x90, 0, 0x73};
	sc_card_t card = {0};

	(void)state;
	memcpy(card.atr.value, contact, sizeof(contact));
	card.atr.len = sizeof(contact);
	assert_int_equal(cie_family_from_atr(&card), CIE_FAMILY_UNKNOWN);
	memcpy(card.atr.value, cie, sizeof(cie));
	card.atr.len = sizeof(cie);
	assert_int_equal(cie_family_from_atr(&card), CIE_FAMILY_GEMALTO);
	memcpy(card.atr.value, cie2, sizeof(cie2));
	card.atr.len = sizeof(cie2);
	assert_int_equal(cie_family_from_atr(&card), CIE_FAMILY_GEMALTO);
}

int
main(void)
{
	sc_context_t ctx = {0};
#ifdef USE_OPENSSL3_LIBCTX
	ossl3ctx_t ossl = {0};
	ctx.ossl3ctx = &ossl;
#endif
	const struct CMUnitTest tests[] = {
			cmocka_unit_test_prestate(test_crypto, &ctx),
			cmocka_unit_test(test_padding),
			cmocka_unit_test(test_tlv),
			cmocka_unit_test_prestate(test_sm_response, &ctx),
#ifndef OPENSSL_NO_CMS
			cmocka_unit_test(test_lds_groups),
#endif
			cmocka_unit_test(test_gemalto_atr),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
