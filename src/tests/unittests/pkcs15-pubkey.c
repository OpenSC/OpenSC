/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Synthetic public key fixtures only: no card data or hardware access. */
#include <stdlib.h>
#include <string.h>

#include "libopensc/internal.h"
#include "libopensc/pkcs15.h"
#include "torture.h"

/* Ed25519 public key from RFC 8032, section 7.1, test 1 */
#define ED25519_POINT \
	0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, \
			0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, \
			0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, \
			0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a

static const u8 ed25519_point[] = {ED25519_POINT};
static const u8 ed25519_octet_string[] = {0x04, 0x20, ED25519_POINT};
static const u8 ed25519_bit_string[] = {0x03, 0x21, 0x00, ED25519_POINT};

static int
setup(void **state)
{
	sc_context_t *ctx = NULL;

	if (sc_establish_context(&ctx, "pkcs15-pubkey") != SC_SUCCESS)
		return -1;
	*state = ctx;
	return 0;
}

static int
teardown(void **state)
{
	sc_release_context(*state);
	return 0;
}

static void
decode_eddsa(sc_context_t *ctx, const u8 *buf, size_t len, struct sc_pkcs15_pubkey *key)
{
	memset(key, 0, sizeof(*key));
	key->algorithm = SC_ALGORITHM_EDDSA;
	assert_int_equal(sc_pkcs15_decode_pubkey(ctx, key, buf, len), SC_SUCCESS);
	assert_int_equal(key->u.ec.ecpointQ.len, sizeof(ed25519_point));
	assert_memory_equal(key->u.ec.ecpointQ.value, ed25519_point, sizeof(ed25519_point));
	assert_int_equal(key->u.ec.params.field_length, 8 * sizeof(ed25519_point));
}

static void
torture_eddsa_decode_octet_string(void **state)
{
	struct sc_pkcs15_pubkey key;

	decode_eddsa(*state, ed25519_octet_string, sizeof(ed25519_octet_string), &key);
	sc_pkcs15_erase_pubkey(&key);
}

static void
torture_eddsa_decode_bit_string(void **state)
{
	struct sc_pkcs15_pubkey key;

	decode_eddsa(*state, ed25519_bit_string, sizeof(ed25519_bit_string), &key);
	sc_pkcs15_erase_pubkey(&key);
}

static void
torture_eddsa_encode_decode(void **state)
{
	struct sc_pkcs15_pubkey key, decoded;
	u8 *buf = NULL;
	size_t len = 0;

	decode_eddsa(*state, ed25519_bit_string, sizeof(ed25519_bit_string), &key);
	assert_int_equal(sc_pkcs15_encode_pubkey(*state, &key, &buf, &len), SC_SUCCESS);
	decode_eddsa(*state, buf, len, &decoded);
	free(buf);
	sc_pkcs15_erase_pubkey(&key);
	sc_pkcs15_erase_pubkey(&decoded);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test_setup_teardown(torture_eddsa_decode_octet_string, setup, teardown),
			cmocka_unit_test_setup_teardown(torture_eddsa_decode_bit_string, setup, teardown),
			cmocka_unit_test_setup_teardown(torture_eddsa_encode_decode, setup, teardown),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
