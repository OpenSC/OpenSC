/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Synthetic TokenInfo fixtures only: no card data or hardware access. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "libopensc/internal.h"
#include "libopensc/pkcs15.h"
#include "torture.h"

/* TokenInfo: version, serialNumber, manufacturerID, label, tokenflags, ... */
#define TOKENINFO_HEADER \
	0x02, 0x01, 0x00, \
			0x04, 0x04, 0x12, 0x34, 0x56, 0x78, \
			0x0c, 0x05, 'M', 'a', 'n', 'u', 'f', \
			0x80, 0x04, 't', 'e', 's', 't', \
			0x03, 0x02, 0x06, 0x40

/* supportedAlgorithms with an RSA AlgorithmInfo without the optional objId */
static const u8 algo_without_objid[] = {
		0x30, 0x2a, TOKENINFO_HEADER,
		0xa2, 0x0e, 0x30, 0x0c,
		0x02, 0x01, 0x01,	 /* reference */
		0x02, 0x01, 0x01,	 /* CKM_RSA_PKCS */
		0x05, 0x00,		 /* NULL parameters */
		0x03, 0x02, 0x06, 0x40}; /* supportedOperations */

/* supportedAlgorithms with an ECDSA AlgorithmInfo with namedCurve parameters */
static const u8 algo_with_ec_parameters[] = {
		0x30, 0x3f, TOKENINFO_HEADER,
		0xa2, 0x23, 0x30, 0x21,
		0x02, 0x01, 0x02,					    /* reference */
		0x02, 0x02, 0x10, 0x41,					    /* CKM_ECDSA */
		0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, /* prime256v1 */
		0x03, 0x02, 0x06, 0x40,					    /* supportedOperations */
		0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,	    /* objId */
		0x02, 0x01, 0x05};					    /* algRef */

/* lastUpdate as referencedTime (a path) */
static const u8 last_update_path[] = {
		0x30, 0x26, TOKENINFO_HEADER,
		0xa5, 0x0a, 0x30, 0x08, 0x04, 0x06, 0x3f, 0x00, 0x50, 0x15, 0x50, 0x31};

/* Parse, encode and parse the encoded TokenInfo again */
static void
reencode(const u8 *in, size_t inlen, sc_pkcs15_tokeninfo_t **out)
{
	sc_context_t *ctx = NULL;
	sc_pkcs15_tokeninfo_t *ti = NULL;
	u8 *buf = NULL;
	size_t buflen = 0;
	int r;

	r = sc_establish_context(&ctx, "pkcs15-tokeninfo");
	assert_int_equal(r, SC_SUCCESS);

	ti = sc_pkcs15_tokeninfo_new();
	assert_non_null(ti);
	r = sc_pkcs15_parse_tokeninfo(ctx, ti, in, inlen);
	assert_int_equal(r, SC_SUCCESS);

	r = sc_pkcs15_encode_tokeninfo(ctx, ti, &buf, &buflen);
	assert_int_equal(r, SC_SUCCESS);
	sc_pkcs15_free_tokeninfo(ti);

	*out = sc_pkcs15_tokeninfo_new();
	assert_non_null(*out);
	r = sc_pkcs15_parse_tokeninfo(ctx, *out, buf, buflen);
	assert_int_equal(r, SC_SUCCESS);

	free(buf);
	sc_release_context(ctx);
}

static void
torture_tokeninfo_algo_without_objid(void **state)
{
	sc_pkcs15_tokeninfo_t *ti = NULL;
	struct sc_object_id rsa = {
			{1, 2, 840, 113549, 1, 1, 1, -1}
	};

	reencode(algo_without_objid, sizeof(algo_without_objid), &ti);
	assert_int_equal(ti->supported_algos[0].reference, 1);
	assert_int_equal(ti->supported_algos[0].mechanism, 1);
	assert_false(sc_valid_oid(&ti->supported_algos[0].algo_id));
	assert_false(sc_compare_oid(&ti->supported_algos[0].algo_id, &rsa));
	sc_pkcs15_free_tokeninfo(ti);
}

static void
torture_tokeninfo_algo_with_ec_parameters(void **state)
{
	sc_pkcs15_tokeninfo_t *ti = NULL;
	struct sc_object_id prime256v1 = {
			{1, 2, 840, 10045, 3, 1, 7, -1}
	       };
	struct sc_object_id ec_public_key = {
			{1, 2, 840, 10045, 2, 1, -1}
	    };

	reencode(algo_with_ec_parameters, sizeof(algo_with_ec_parameters), &ti);
	assert_int_equal(ti->supported_algos[0].reference, 2);
	assert_int_equal(ti->supported_algos[0].mechanism, 0x1041);
	assert_true(sc_compare_oid(&ti->supported_algos[0].parameters, &prime256v1));
	assert_true(sc_compare_oid(&ti->supported_algos[0].algo_id, &ec_public_key));
	assert_int_equal(ti->supported_algos[0].algo_ref, 5);
	sc_pkcs15_free_tokeninfo(ti);
}

static void
torture_tokeninfo_last_update_path(void **state)
{
	sc_pkcs15_tokeninfo_t *ti = NULL;
	sc_path_t path;

	sc_format_path("3F0050155031", &path);
	reencode(last_update_path, sizeof(last_update_path), &ti);
	assert_null(ti->last_update.gtime);
	assert_true(sc_compare_path(&ti->last_update.path, &path));
	sc_pkcs15_free_tokeninfo(ti);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(torture_tokeninfo_algo_without_objid),
			cmocka_unit_test(torture_tokeninfo_algo_with_ec_parameters),
			cmocka_unit_test(torture_tokeninfo_last_update_path)};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
