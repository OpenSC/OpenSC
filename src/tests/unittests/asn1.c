/*
 * asn1.c: Unit tests for ASN1 parsers
 *
 * Copyright (C) 2019 Red Hat, Inc.
 *
 * Author: Jakub Jelen <jjelen@redhat.com>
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
#include "libopensc/log.c"
#include "libopensc/asn1.c"

static void
torture_asn1_read_tag_eoc(void **state)
{
	const u8 inputs[] = {0x00, 0xff};
	size_t i;

	for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
		const u8 *p = &inputs[i];
		unsigned int cla = 0xdeadbeefU;
		unsigned int tag = 0xdeadbeefU;
		size_t taglen = (size_t)-1;
		int rv;

		rv = sc_asn1_read_tag(&p, 1, &cla, &tag, &taglen);
		assert_int_equal(rv, SC_SUCCESS);
		assert_null(p);
		assert_int_equal(cla, SC_ASN1_TAG_UNIVERSAL);
		assert_int_equal(tag, SC_ASN1_TAG_EOC);
		assert_int_equal(taglen, 0);
	}
}

/* The last argument is an OID value */
#define TORTURE_OID(name, asn1_data, ...) \
	static void torture_asn1_oid_## name (void **state) \
	{ \
		u8 data[] = asn1_data; \
		size_t datalen = sizeof(data) - 1; \
		struct sc_object_id ref_oid = {{__VA_ARGS__}}; \
		struct sc_object_id oid; \
		int rv; \
		u8 *buf = NULL; \
		size_t buflen = 0; \
	\
		rv = sc_asn1_decode_object_id(data, datalen, &oid); \
		assert_int_equal(rv, SC_SUCCESS); \
		assert_int_equal(sc_compare_oid(&ref_oid, &oid), 1); /* XXX */ \
		rv = sc_asn1_encode_object_id(&buf, &buflen, &oid); \
		assert_int_equal(rv, SC_SUCCESS); \
		assert_int_equal(buflen, datalen); \
		assert_memory_equal(buf, data, buflen); \
		free(buf); \
	}
#define TORTURE_OID_ERROR(name, asn1_data, error) \
	static void torture_asn1_oid_## name (void **state) \
	{ \
		u8 data[] = asn1_data; \
		size_t datalen = sizeof(data) - 1; \
		struct sc_object_id oid; \
		int rv; \
	\
		rv = sc_asn1_decode_object_id(data, datalen, &oid); \
		assert_int_equal(rv, error); \
	}

/* Without the tag (0x06) and length */
/* Small OID values */
TORTURE_OID(small, "\x01\x02\x03\x04\x05\x06", 0, 1, 2, 3, 4, 5, 6, -1)
/* Limit what we can fit into the first byte */
TORTURE_OID(limit, "\x7F", 2, 47, -1)
/* The second octet already overflows to the second byte */
TORTURE_OID(two_byte, "\x81\x00", 2, 48, -1)
/* Existing OID ec publickey */
TORTURE_OID(ecpubkey, "\x2A\x86\x48\xCE\x3D\x02\x01", 1, 2, 840, 10045, 2, 1, -1)

/* Negative tests */
/* Missing second byte, even though indicated with the first bit */
TORTURE_OID_ERROR(missing, "\x81", SC_ERROR_INVALID_ASN1_OBJECT)
/* Missing second byte in later identifiers */
TORTURE_OID_ERROR(missing_second, "\x2A\x48\x81", SC_ERROR_INVALID_ASN1_OBJECT)
/* Non-minimal encoding of first part */
TORTURE_OID_ERROR(non_minimal_second, "\x2A\x80\x01", SC_ERROR_INVALID_ASN1_OBJECT)
/* Non-minimal encoding of first part */
TORTURE_OID_ERROR(non_minimal, "\x80\x01", SC_ERROR_INVALID_ASN1_OBJECT)

/*
 * Test undefined behavior of too large parts of OID encoding
 *
 * The specification does not place any limits to these values, but they
 * are internally in opensc stored as ints so it makes sense to reject
 * the too-large onese for now, rather than causing undefined overflow.
 *
 * https://oss-fuzz.com/testcase-detail/5673497895895040
 */
#if INT_MAX == 2147483647
/* 2.5.4.2147483647 (The last part is largest 32 bit integer) */
TORTURE_OID(last_int_max, "\x55\x04\x87\xFF\xFF\xFF\x7F", 2, 5, 4, 2147483647, -1)
/* 2.2147483647.4.3 (The second part is largest 32 bit integer) */
TORTURE_OID(first_int_max, "\x88\x80\x80\x80\x4F\x04\x03", 2, 2147483647, 4, 3, -1)
#else
/* 2.5.4.2147483647 (The last part is largest 32 bit integer) */
TORTURE_OID_ERROR(last_int_max, "\x55\x04\x87\xFF\xFF\xFF\x7F", SC_ERROR_NOT_SUPPORTED)
/* 2.2147483647.4.3 (The second part is largest 32 bit integer) */
TORTURE_OID_ERROR(first_int_max, "\x88\x80\x80\x80\x4F\x04\x03", SC_ERROR_NOT_SUPPORTED)
#endif

/* 2.5.4.2147483648 (The last part is 32 bit integer overflow) */
TORTURE_OID_ERROR(last_32b_overflow, "\x55\x04\x88\x80\x80\x80\x00", SC_ERROR_NOT_SUPPORTED)
/* 2.2147483648.4.3 (The second part is 32 bit integer overflow) */
TORTURE_OID_ERROR(first_32b_overflow, "\x88\x80\x80\x80\x50\x04\x03", SC_ERROR_NOT_SUPPORTED)
/* TODO SC_MAX_OBJECT_ID_OCTETS */

/* sc_format_oid() reads an OID written as dotted decimal text */
#define TORTURE_FORMAT_OID(name, text, ...) \
	static void torture_format_oid_##name(void **state) \
	{ \
		struct sc_object_id ref_oid = {{__VA_ARGS__}}; \
		struct sc_object_id oid, decoded; \
		u8 *buf = NULL; \
		size_t buflen = 0; \
\
		assert_int_equal(sc_format_oid(&oid, text), SC_SUCCESS); \
		assert_int_equal(sc_compare_oid(&ref_oid, &oid), 1); \
		/* What is read from text can be written as DER and read again */ \
		assert_int_equal(sc_asn1_encode_object_id(&buf, &buflen, &oid), SC_SUCCESS); \
		assert_int_equal(sc_asn1_decode_object_id(buf, buflen, &decoded), SC_SUCCESS); \
		assert_int_equal(sc_compare_oid(&oid, &decoded), 1); \
		free(buf); \
	}
#define TORTURE_FORMAT_OID_ERROR(name, text) \
	static void torture_format_oid_##name(void **state) \
	{ \
		struct sc_object_id oid; \
\
		assert_int_equal(sc_format_oid(&oid, text), SC_ERROR_INVALID_ARGUMENTS); \
		assert_int_equal(sc_valid_oid(&oid), 0); \
	}

TORTURE_FORMAT_OID(ecpubkey, "1.2.840.10045.2.1", 1, 2, 840, 10045, 2, 1, -1)
/* An arc of 0 is one digit: first, in the middle and last */
TORTURE_FORMAT_OID(zero_arcs, "0.1.0.2.0", 0, 1, 0, 2, 0, -1)
/* As many arcs as sc_asn1_decode_object_id() takes */
TORTURE_FORMAT_OID(max_arcs, "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15",
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, -1)
#if INT_MAX == 2147483647
TORTURE_FORMAT_OID(int_max, "2.5.4.2147483647", 2, 5, 4, 2147483647, -1)
#endif

/* Negative tests */
/* More arcs than sc_asn1_decode_object_id() takes */
TORTURE_FORMAT_OID_ERROR(too_many_arcs, "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16")
TORTURE_FORMAT_OID_ERROR(too_many_arcs_dot, "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.")
TORTURE_FORMAT_OID_ERROR(far_too_many_arcs, "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17")
/* Arcs that do not fit an int */
TORTURE_FORMAT_OID_ERROR(int_overflow, "2.5.4.2147483648")
TORTURE_FORMAT_OID_ERROR(uint_overflow, "2.5.4.4294967297")
TORTURE_FORMAT_OID_ERROR(long_overflow, "2.5.4.99999999999999999999")
/* Arcs that are not decimal numbers */
TORTURE_FORMAT_OID_ERROR(empty_first, ".1.2")
TORTURE_FORMAT_OID_ERROR(empty_middle, "1..2")
TORTURE_FORMAT_OID_ERROR(empty_last, "1.2.")
TORTURE_FORMAT_OID_ERROR(max_arcs_dot, "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.")
TORTURE_FORMAT_OID_ERROR(sign_first, "+1.2.3")
TORTURE_FORMAT_OID_ERROR(minus_first, "-2.5")
TORTURE_FORMAT_OID_ERROR(space_first, " 1.2.3")
TORTURE_FORMAT_OID_ERROR(sign_later, "1.+2")
TORTURE_FORMAT_OID_ERROR(minus_later, "1.-2")
TORTURE_FORMAT_OID_ERROR(space_later, "1. 2")
TORTURE_FORMAT_OID_ERROR(empty, "")
/* Text after the last arc */
TORTURE_FORMAT_OID_ERROR(letter_last, "1.2.3x")
TORTURE_FORMAT_OID_ERROR(space_last, "1.2.3 ")
/* Arcs with leading zeros */
TORTURE_FORMAT_OID_ERROR(zero_led_first, "01.2.3")
TORTURE_FORMAT_OID_ERROR(zero_led_middle, "1.02.3")
TORTURE_FORMAT_OID_ERROR(zero_led_last, "1.2.03")
TORTURE_FORMAT_OID_ERROR(zeros_arc, "1.00.3")

#define TORTURE_INTEGER(name, asn1_data, int_value) \
	static void torture_asn1_integer_## name (void **state) \
	{ \
		u8 data[] = asn1_data; \
		size_t datalen = sizeof(data) - 1; \
		int value = 0; \
		int rv; \
		u8 *buf = NULL; \
		size_t buflen = 0; \
	\
		rv = sc_asn1_decode_integer(data, datalen, &value, 1); \
		assert_int_equal(rv, SC_SUCCESS); \
		assert_int_equal(value, int_value); \
		rv = asn1_encode_integer(value, &buf, &buflen); \
		assert_int_equal(rv, SC_SUCCESS); \
		assert_int_equal(buflen, datalen); \
		assert_memory_equal(buf, data, buflen); \
		free(buf); \
	}
#define TORTURE_INTEGER_ERROR(name, asn1_data, error) \
	static void torture_asn1_integer_## name (void **state) \
	{ \
		u8 data[] = asn1_data; \
		size_t datalen = sizeof(data) - 1; \
		int value = 0; \
		int rv; \
	\
		rv = sc_asn1_decode_integer(data, datalen, &value, 1); \
		assert_int_equal(rv, error); \
	}
#define TORTURE_INTEGER_NONSTRICT(name, asn1_data, error, int_value) \
	static void torture_asn1_integer_## name (void **state) \
	{ \
		u8 data[] = asn1_data; \
		size_t datalen = sizeof(data) - 1; \
		int value = 0; \
		int rv; \
	\
		rv = sc_asn1_decode_integer(data, datalen, &value, 1); \
		assert_int_equal(rv, error); \
		/* but we can parse them without the strict checking */ \
		rv = sc_asn1_decode_integer(data, datalen, &value, 0); \
		assert_int_equal(rv, SC_SUCCESS); \
		assert_int_equal(value, int_value); \
	}

/* Data are without the Tag (0x02) and Length */
/* Positive test cases, mostly corner cases */
TORTURE_INTEGER(zero, "\x00", 0)
TORTURE_INTEGER(one, "\x01", 1)
TORTURE_INTEGER(minus_one, "\xFF", -1)
TORTURE_INTEGER(padded_128, "\x00\x80", 128)
TORTURE_INTEGER(max2, "\x7F\xFF", 32767)
TORTURE_INTEGER(min2, "\x80\x00", -32768)

#if INT_MAX == 2147483647
TORTURE_INTEGER(max4, "\x7F\xFF\xFF\xFF", 2147483647)
TORTURE_INTEGER(min4, "\x80\x00\x00\x00", INT_MIN)
#else
TORTURE_INTEGER_ERROR(max4, "\x7F\xFF\xFF\xFF", SC_ERROR_NOT_SUPPORTED)
TORTURE_INTEGER_ERROR(min4, "\x80\x00\x00\x00", SC_ERROR_NOT_SUPPORTED)
#endif

/* Negative test cases */
TORTURE_INTEGER_ERROR(null, "", SC_ERROR_INVALID_ASN1_OBJECT)
TORTURE_INTEGER_ERROR(over, "\x7F\xFF\xFF\xFF\xFF", SC_ERROR_NOT_SUPPORTED)

/* Tests fail in strict mode, but work otherwise */
TORTURE_INTEGER_NONSTRICT(padded_zero, "\x00\x00", SC_ERROR_INVALID_ASN1_OBJECT, 0)
TORTURE_INTEGER_NONSTRICT(padded_one, "\x00\x01", SC_ERROR_INVALID_ASN1_OBJECT, 1)
TORTURE_INTEGER_NONSTRICT(padded_minus_one, "\xFF\xFF", SC_ERROR_INVALID_ASN1_OBJECT, -1)
TORTURE_INTEGER_NONSTRICT(padded_127, "\x00\x7F", SC_ERROR_INVALID_ASN1_OBJECT, 127)

/*
 * Test undefined behavior of negative INTEGERS handling.
 * https://oss-fuzz.com/testcase-detail/5125815506829312
 *
 * The issue was not actually the size of the integers, but that first
 * negative value wrote ones to the whole integer and it was not possible
 * to shift values afterward.
 */
TORTURE_INTEGER(negative, "\xff\x20", -224)

#define TORTURE_BIT_FIELD(name, asn1_data, int_value) \
	static void torture_asn1_bit_field_## name (void **state) \
	{ \
		u8 data[] = asn1_data; \
		size_t datalen = sizeof(data) - 1; \
		unsigned int value = 0; \
		size_t value_len = sizeof(value); \
		int rv; \
	\
		rv = decode_bit_field(data, datalen, &value, value_len, 1); \
		assert_int_equal(rv, SC_SUCCESS); \
		assert_int_equal(value, int_value); \
	}
#define TORTURE_BIT_FIELD_ERROR(name, asn1_data, error) \
	static void torture_asn1_bit_field_## name (void **state) \
	{ \
		u8 data[] = asn1_data; \
		size_t datalen = sizeof(data) - 1; \
		unsigned int value = 0; \
		size_t value_len = sizeof(value); \
		int rv; \
	\
		rv = decode_bit_field(data, datalen, &value, value_len, 1); \
		assert_int_equal(rv, error); \
	}
/* Without the Tag (0x03) and Length */
/* Simple value 0 */
TORTURE_BIT_FIELD(zero, "\x07\x00", 0)
/* Simple value 1 */
TORTURE_BIT_FIELD(one, "\x07\x80", 1)
/* This is the last value that can be represented in the unsigned int */
TORTURE_BIT_FIELD(uint_max, "\x00\xff\xff\xff\xff", UINT_MAX)
/* Valid padding */
TORTURE_BIT_FIELD(padding, "\x01\xfe", 127)
/* Empty bit field needs zero padding */
TORTURE_BIT_FIELD(zero_only, "\x00", 0)

/* Negative test cases */
/* Too large unused bits field */
TORTURE_BIT_FIELD_ERROR(large_unused_bits, "\x20\xff\xff\xff\xff", SC_ERROR_INVALID_ASN1_OBJECT)
/* Too large to represent in the unsigned int type */
TORTURE_BIT_FIELD_ERROR(too_large, "\x00\xff\xff\xff\xff\xff", SC_ERROR_BUFFER_TOO_SMALL)
/* Invalid (non-zero bits) padding */
TORTURE_BIT_FIELD_ERROR(invalid_padding, "\x01\xff", SC_ERROR_INVALID_ASN1_OBJECT)
/* Empty bit field with non-zero zero-bits */
TORTURE_BIT_FIELD_ERROR(zero_invalid, "\x07", SC_ERROR_INVALID_ASN1_OBJECT)
/* Empty BIT FIELD is not valid */
TORTURE_BIT_FIELD_ERROR(empty, "", SC_ERROR_INVALID_ASN1_OBJECT)

/* Setup context */
static int setup_sc_context(void **state)
{
	sc_context_t *ctx = NULL;
	int rv;

	rv = sc_establish_context(&ctx, "asn1");
	assert_non_null(ctx);
	assert_int_equal(rv, SC_SUCCESS);

	*state = ctx;

	return 0;
}

/* Cleanup context */
static int teardown_sc_context(void **state)
{
	sc_context_t *ctx = *state;
	int rv;

	rv = sc_release_context(ctx);
	assert_int_equal(rv, SC_SUCCESS);

	return 0;
}

#define DEPTH 1
static void torture_asn1_decode_entry_octet_string_empty(void **state)
{
	sc_context_t *ctx = *state;
	/* Skipped the Tag and Length (0x04, 0x00) */
	const u8 octet_string[1] = {0};
	struct sc_asn1_entry asn1_struct[2] = {
		{ "direct",     SC_ASN1_OCTET_STRING, SC_ASN1_CTX | SC_ASN1_CONS, SC_ASN1_ALLOC, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	u8 *result = NULL;
	size_t resultlen = 0;
	int rv;

	/* set the pointers to the expected results */
	sc_format_asn1_entry(asn1_struct, &result, &resultlen, 0);
	rv = asn1_decode_entry(ctx, asn1_struct, octet_string, 0, DEPTH);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(resultlen, 0);
	assert_null(result);
}

static void torture_asn1_decode_entry_octet_string_short(void **state)
{
	sc_context_t *ctx = *state;
	/* Skipped the Tag and Length (0x04, 0x01) */
	const u8 octet_string[] = {0xbc};
	struct sc_asn1_entry asn1_struct[2] = {
		{ "direct",     SC_ASN1_OCTET_STRING, SC_ASN1_CTX | SC_ASN1_CONS,
			SC_ASN1_ALLOC, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	u8 *result = NULL;
	size_t resultlen = 0;
	int rv;

	/* set the pointers to the expected results */
	sc_format_asn1_entry(asn1_struct, &result, &resultlen, 0);
	rv = asn1_decode_entry(ctx, asn1_struct, octet_string, sizeof(octet_string), DEPTH);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(resultlen, sizeof(octet_string));
	assert_memory_equal(result, octet_string, resultlen);
	free(result);
}

/* In case of we expect UNSIGNED value from this, the parser already takes
 * care of removing initial zero byte, which is used to avoid mismatches with
 * negative integers */
static void torture_asn1_decode_entry_octet_string_unsigned(void **state)
{
	sc_context_t *ctx = *state;
	/* Skipped the Tag and Length (0x04, 0x02) */
	const u8 octet_string[] = {0x00, 0xff};
	struct sc_asn1_entry asn1_struct[2] = {
		{ "direct",     SC_ASN1_OCTET_STRING, SC_ASN1_CTX | SC_ASN1_CONS,
			SC_ASN1_ALLOC | SC_ASN1_UNSIGNED, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	u8 *result = NULL;
	size_t resultlen = 0;
	int rv;

	/* set the pointers to the expected results */
	sc_format_asn1_entry(asn1_struct, &result, &resultlen, 0);
	rv = asn1_decode_entry(ctx, asn1_struct, octet_string, sizeof(octet_string), DEPTH);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(resultlen, sizeof(octet_string) -1);
	assert_memory_equal(result, octet_string + 1, resultlen);
	free(result);
}

static void torture_asn1_decode_entry_octet_string_pre_allocated(void **state)
{
	sc_context_t *ctx = *state;
	/* Skipped the Tag and Length (0x04, 0x02) */
	const u8 octet_string[] = {0x01, 0x02, 0x03, 0x04};
	struct sc_asn1_entry asn1_struct[2] = {
		{ "direct",     SC_ASN1_OCTET_STRING, SC_ASN1_CTX | SC_ASN1_CONS, 0, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	u8 result[8];
	size_t resultlen = sizeof(result);
	int rv;

	/* set the pointers to the expected results */
	sc_format_asn1_entry(asn1_struct, &result, &resultlen, 0);
	rv = asn1_decode_entry(ctx, asn1_struct, octet_string, sizeof(octet_string), DEPTH);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(resultlen, sizeof(octet_string));
	assert_memory_equal(result, octet_string, resultlen);
}

static void torture_asn1_decode_entry_octet_string_pre_allocated_truncate(void **state)
{
	sc_context_t *ctx = *state;
	/* Skipped the Tag and Length (0x04, 0x02) */
	const u8 octet_string[] = {0x01, 0x02, 0x03, 0x04};
	struct sc_asn1_entry asn1_struct[2] = {
		{ "direct",     SC_ASN1_OCTET_STRING, SC_ASN1_CTX | SC_ASN1_CONS, 0, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	u8 result[2];
	size_t resultlen = sizeof(result);
	int rv;

	/* set the pointers to the expected results */
	sc_format_asn1_entry(asn1_struct, &result, &resultlen, 0);
	rv = asn1_decode_entry(ctx, asn1_struct, octet_string, sizeof(octet_string), DEPTH);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(resultlen, sizeof(result));
	assert_memory_equal(result, octet_string, resultlen);
}

static void torture_asn1_decode_entry_bit_string_empty(void **state)
{
	sc_context_t *ctx = *state;
	/* Skipped the Tag and Length (0x04, 0x00) */
	const u8 bit_string[] = {0x00};
	struct sc_asn1_entry asn1_struct[2] = {
		{ "signatureValue", SC_ASN1_BIT_STRING, SC_ASN1_TAG_BIT_STRING, SC_ASN1_ALLOC, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	u8 *result = NULL;
	size_t resultlen = 0;
	int rv;

	/* set the pointers to the expected results */
	sc_format_asn1_entry(asn1_struct, &result, &resultlen, 0);
	rv = asn1_decode_entry(ctx, asn1_struct, bit_string, sizeof(bit_string), DEPTH);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(resultlen, 0);
	assert_null(result);
}

static void torture_asn1_decode_entry_bit_string_short(void **state)
{
	sc_context_t *ctx = *state;
	/* Skipped the Tag and Length (0x04, 0x00) */
	const u8 bit_string[] = {0x00, 0xFE};
	/* By default, the bit string has MSB on the right. Yay */
	const u8 exp_result[] = {0x7F};
	struct sc_asn1_entry asn1_struct[2] = {
		{ "signatureValue", SC_ASN1_BIT_STRING, SC_ASN1_TAG_BIT_STRING, SC_ASN1_ALLOC, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	u8 *result = NULL;
	size_t resultlen = 0;
	int rv;

	/* set the pointers to the expected results */
	sc_format_asn1_entry(asn1_struct, &result, &resultlen, 0);
	rv = asn1_decode_entry(ctx, asn1_struct, bit_string, sizeof(bit_string), DEPTH);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(resultlen, 8);
	assert_memory_equal(exp_result, result, resultlen/8);
	free(result);
}

/* This modification does not invert the bit order */
static void torture_asn1_decode_entry_bit_string_ni(void **state)
{
	sc_context_t *ctx = *state;
	/* Skipped the Tag and Length (0x04, 0x00) */
	const u8 bit_string[] = {0x00, 0xFE};
	struct sc_asn1_entry asn1_struct[2] = {
		{ "signatureValue", SC_ASN1_BIT_STRING_NI, SC_ASN1_TAG_BIT_STRING, SC_ASN1_ALLOC, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	u8 *result = NULL;
	size_t resultlen = 0;
	int rv;

	/* set the pointers to the expected results */
	sc_format_asn1_entry(asn1_struct, &result, &resultlen, 0);
	rv = asn1_decode_entry(ctx, asn1_struct, bit_string, sizeof(bit_string), DEPTH);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(resultlen, 8);
	assert_memory_equal(bit_string + 1, result, resultlen/8);
	free(result);
}

static void torture_asn1_put_tag_short(void **state)
{
	unsigned int tag = 0xAC;
	const u8 expected[] = {0xAC, 0x01, 0x02};
	const u8 data[] = {0x02};
	size_t data_len = 1;
	u8 out[10];
	size_t out_len = sizeof(out);
	u8 *p = out;
	int rv;

	/* Without the out and out_len we are getting expected length */
	rv = sc_asn1_put_tag(tag, data, data_len, NULL, 0, &p);
	assert_int_equal(rv, sizeof(expected));
	assert_ptr_equal(p, out);

	/* Now we do the actual encoding */
	rv = sc_asn1_put_tag(tag, data, data_len, out, out_len, &p);
	assert_int_equal(rv, SC_SUCCESS);
	assert_memory_equal(out, expected, sizeof(expected));
	assert_ptr_equal(p, out + sizeof(expected));

	/* Short buffer */
	rv = sc_asn1_put_tag(tag, data, data_len, out, 2, &p);
	assert_int_equal(rv, SC_ERROR_BUFFER_TOO_SMALL);
}

static void torture_asn1_put_tag_long_tag(void **state)
{
	/* Max supported value already encoded as ASN1 tag */
	unsigned int tag = 0xFFFFFF7F;
	const u8 expected[] = {0xFF, 0xFF, 0xFF, 0x7F, 0x01, 0x02};
	const u8 data[] = {0x02};
	size_t data_len = 1;
	u8 out[10];
	size_t out_len = sizeof(out);
	u8 *p = out;
	int rv;

	/* Without the out and out_len we are getting expected length */
	rv = sc_asn1_put_tag(tag, data, data_len, NULL, 0, &p);
	assert_int_equal(rv, sizeof(expected));
	assert_ptr_equal(p, out);

	/* Now we do the actual encoding */
	rv = sc_asn1_put_tag(tag, data, data_len, out, out_len, &p);
	assert_int_equal(rv, SC_SUCCESS);
	assert_memory_equal(out, expected, sizeof(expected));
	assert_ptr_equal(p, out + sizeof(expected));

	/* The buffer is too small */
	rv = sc_asn1_put_tag(tag, data, data_len, out, 5, &p);
	assert_int_equal(rv, SC_ERROR_BUFFER_TOO_SMALL);

	/* the MSB of last byte needs to be 0 */
	tag = 0xFFFFFF8F;
	rv = sc_asn1_put_tag(tag, data, data_len, NULL, 0, NULL);
	assert_int_equal(rv, SC_ERROR_INVALID_DATA);

	/* the MSB of all byts needs to be 1 */
	tag = 0xFFFF7F7F;
	rv = sc_asn1_put_tag(tag, data, data_len, NULL, 0, NULL);
	assert_int_equal(rv, SC_ERROR_INVALID_DATA);

	/* First byte has bits 5-1 set to 1 */
	tag = 0xE0FFFF7F;
	rv = sc_asn1_put_tag(tag, data, data_len, NULL, 0, NULL);
	assert_int_equal(rv, SC_ERROR_INVALID_DATA);
}

static void torture_asn1_put_tag_long_data(void **state)
{
	unsigned int tag = 0xAC;
	const u8 expected[131] = {0xAC, 0x81, 0x80, 0x00, /* the rest is zero */};
	const u8 data[128] = {0};
	size_t data_len = sizeof(data);
	u8 out[200];
	size_t out_len = sizeof(out);
	u8 *p = out;
	int rv;

	/* Without the out and out_len we are getting expected length */
	rv = sc_asn1_put_tag(tag, data, data_len, NULL, 0, &p);
	assert_int_equal(rv, sizeof(expected));
	assert_ptr_equal(p, out);

	/* Now we do the actual encoding */
	rv = sc_asn1_put_tag(tag, data, data_len, out, out_len, &p);
	assert_int_equal(rv, SC_SUCCESS);
	assert_memory_equal(out, expected, sizeof(expected));
	assert_ptr_equal(p, out + sizeof(expected));

	/* The buffer is too small */
	rv = sc_asn1_put_tag(tag, data, data_len, out, 130, &p);
	assert_int_equal(rv, SC_ERROR_BUFFER_TOO_SMALL);
}

static void torture_asn1_put_tag_without_data(void **state)
{
	unsigned int tag = 0xAC;
	const u8 expected[] = {0xAC, 0x01};
	size_t data_len = 1;
	u8 out[10];
	size_t out_len = sizeof(out);
	u8 *p = out;
	int rv;

	/* Without the out and out_len we are getting expected length */
	rv = sc_asn1_put_tag(tag, NULL, data_len, NULL, 0, &p);
	assert_int_equal(rv, sizeof(expected) + data_len);
	assert_ptr_equal(p, out);

	/* Now we do the actual encoding, but data field is not filled */
	rv = sc_asn1_put_tag(tag, NULL, data_len, out, out_len, &p);
	assert_int_equal(rv, SC_SUCCESS);
	assert_memory_equal(out, expected, sizeof(expected));
	assert_ptr_equal(p, out + sizeof(expected));
}

static void torture_asn1_encode_simple(void **state)
{
	sc_context_t *ctx = *state;
	struct sc_asn1_entry asn1[] = {
		{ "OctetString", SC_ASN1_OCTET_STRING, 0x05, SC_ASN1_PRESENT, NULL, NULL },
		{ NULL , 0 , 0 , 0 , NULL , NULL }
	};
	u8 expected[] = {0x05, 0x09, 't', 'e', 's', 't', ' ', 'd', 'a', 't', 'a'};
	char *data = "test data";
	size_t datalen = strlen(data);
	u8 *outptr = NULL;
	size_t outlen = 0;
	int rv;

	/* NULL arguments should not crash */
	rv = sc_asn1_encode(NULL, NULL, NULL, NULL);
	assert_int_equal(rv, SC_ERROR_INVALID_ARGUMENTS);

	/* NULL asn1 entry should not crash */
	rv = sc_asn1_encode(ctx, NULL, NULL, NULL);
	assert_int_equal(rv, SC_ERROR_INVALID_ARGUMENTS);

	/* Real example of encoding an octet string */
	asn1[0].parm = data;
	asn1[0].arg = &datalen;
	rv = sc_asn1_encode(ctx, asn1, &outptr, &outlen);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(outlen, sizeof(expected));
	assert_memory_equal(expected, outptr, sizeof(expected));
	free(outptr);

	/* Context is not needed */
	rv = sc_asn1_encode(NULL, asn1, &outptr, &outlen);
	assert_int_equal(rv, SC_SUCCESS);
	free(outptr);
}

/* An unsigned value with its top bit set is prefixed with a zero byte. A
 * value of no bytes has no top bit, regardless of what the buffer holds */
static void
torture_asn1_encode_unsigned(void **state)
{
	sc_context_t *ctx = *state;
	// clang-format off
	struct sc_asn1_entry asn1[] = {
		{ "Integer", SC_ASN1_OCTET_STRING, SC_ASN1_TAG_INTEGER, SC_ASN1_PRESENT | SC_ASN1_UNSIGNED, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	// clang-format on
	u8 expected[] = {0x02, 0x02, 0x00, 0x80};
	u8 data[] = {0x80};
	size_t datalen = sizeof(data);
	u8 *outptr = NULL;
	size_t outlen = 0;
	int rv;

	asn1[0].parm = data;
	asn1[0].arg = &datalen;
	rv = sc_asn1_encode(ctx, asn1, &outptr, &outlen);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(outlen, sizeof(expected));
	assert_memory_equal(expected, outptr, sizeof(expected));
	free(outptr);

	/* Zero length: no padding, and an empty integer is not encoded */
	datalen = 0;
	outptr = NULL;
	rv = sc_asn1_encode(ctx, asn1, &outptr, &outlen);
	assert_int_equal(rv, SC_ERROR_INVALID_ASN1_OBJECT);
	assert_null(outptr);
}

static void
torture_asn1_sig_value_rs_to_sequence(void **state)
{
	sc_context_t *ctx = *state;
	u8 expected[] = {0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01};
	u8 rs[] = {0x00, 0x80, 0x00, 0x01};
	u8 *outptr = NULL;
	size_t outlen = 0;
	int rv;

	rv = sc_asn1_sig_value_rs_to_sequence(ctx, rs, sizeof(rs), &outptr, &outlen);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(outlen, sizeof(expected));
	assert_memory_equal(expected, outptr, sizeof(expected));
	free(outptr);

	/* No room for R and S: the byte at the pointer must not decide */
	outptr = NULL;
	rv = sc_asn1_sig_value_rs_to_sequence(ctx, rs + 1, 0, &outptr, &outlen);
	assert_int_equal(rv, SC_ERROR_INVALID_ASN1_OBJECT);
	assert_null(outptr);

	rv = sc_asn1_sig_value_rs_to_sequence(ctx, rs + 1, 1, &outptr, &outlen);
	assert_int_equal(rv, SC_ERROR_INVALID_ASN1_OBJECT);
	assert_null(outptr);
}

/*
 * Tests for SC_ASN1_OPTIONAL on SC_ASN1_CHOICE entries.
 *
 * Schema used in the first four tests (outer has three entries):
 *   before  INTEGER          mandatory
 *   choice  CHOICE(NULL|OID) optional in tests 1,2,4; mandatory in test 3
 *   after   INTEGER          mandatory
 *
 * The end-of-stream test (test 5) omits the "after" field.
 */
static void
torture_asn1_decode_optional_choice_absent(void **state)
{
	sc_context_t *ctx = *state;
	// clang-format off
	struct sc_asn1_entry choice_alts[3] = {
		{ "null_alt",   SC_ASN1_NULL,   SC_ASN1_TAG_NULL,   0, NULL, NULL },
		{ "object_alt", SC_ASN1_OBJECT, SC_ASN1_TAG_OBJECT, 0, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	struct sc_asn1_entry outer[4] = {
		{ "before", SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0,                NULL, NULL },
		{ "choice", SC_ASN1_CHOICE,  0,                   SC_ASN1_OPTIONAL, NULL, NULL },
		{ "after",  SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0,                NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	// clang-format on
	/* INTEGER(1), no CHOICE tag, INTEGER(2) */
	const u8 data[] = {0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
	int before = 0, after = 0;
	int rv;

	sc_format_asn1_entry(&outer[0], &before, NULL, 0);
	sc_format_asn1_entry(&outer[1], choice_alts, NULL, 0);
	sc_format_asn1_entry(&outer[2], &after, NULL, 0);

	rv = sc_asn1_decode(ctx, outer, data, sizeof(data), NULL, NULL);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(before, 1);
	assert_int_equal(after, 2);
	assert_false(choice_alts[0].flags & SC_ASN1_PRESENT);
	assert_false(choice_alts[1].flags & SC_ASN1_PRESENT);
}

static void
torture_asn1_decode_optional_choice_present(void **state)
{
	sc_context_t *ctx = *state;
	struct sc_object_id oid_val;
	// clang-format off
	struct sc_asn1_entry choice_alts[3] = {
		{ "null_alt",   SC_ASN1_NULL,   SC_ASN1_TAG_NULL,   0, NULL, NULL },
		{ "object_alt", SC_ASN1_OBJECT, SC_ASN1_TAG_OBJECT, 0, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	struct sc_asn1_entry outer[4] = {
		{ "before", SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0,                NULL, NULL },
		{ "choice", SC_ASN1_CHOICE,  0,                   SC_ASN1_OPTIONAL, NULL, NULL },
		{ "after",  SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0,                NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	// clang-format on
	/* INTEGER(1), OID {1.2} (0x06 0x01 0x2a — matches second CHOICE alternative), INTEGER(2) */
	const u8 data[] = {0x02, 0x01, 0x01, 0x06, 0x01, 0x2a, 0x02, 0x01, 0x02};
	int before = 0, after = 0;
	int rv;

	sc_format_asn1_entry(&choice_alts[1], &oid_val, NULL, 0);
	sc_format_asn1_entry(&outer[0], &before, NULL, 0);
	sc_format_asn1_entry(&outer[1], choice_alts, NULL, 0);
	sc_format_asn1_entry(&outer[2], &after, NULL, 0);

	rv = sc_asn1_decode(ctx, outer, data, sizeof(data), NULL, NULL);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(before, 1);
	assert_int_equal(after, 2);
	assert_false(choice_alts[0].flags & SC_ASN1_PRESENT);
	assert_true(choice_alts[1].flags & SC_ASN1_PRESENT);
	assert_int_equal(oid_val.value[0], 1);
	assert_int_equal(oid_val.value[1], 2);
}

static void
torture_asn1_decode_mandatory_choice_absent(void **state)
{
	sc_context_t *ctx = *state;
	// clang-format off
	struct sc_asn1_entry choice_alts[3] = {
		{ "null_alt",   SC_ASN1_NULL,   SC_ASN1_TAG_NULL,   0, NULL, NULL },
		{ "object_alt", SC_ASN1_OBJECT, SC_ASN1_TAG_OBJECT, 0, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	struct sc_asn1_entry outer[4] = {
		{ "before", SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0, NULL, NULL },
		{ "choice", SC_ASN1_CHOICE,  0,                   0, NULL, NULL }, /* NOT optional */
		{ "after",  SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	// clang-format on
	/* INTEGER(1), no CHOICE tag, INTEGER(2) — CHOICE is mandatory so this must fail */
	const u8 data[] = {0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
	int before = 0, after = 0;
	int rv;

	sc_format_asn1_entry(&outer[0], &before, NULL, 0);
	sc_format_asn1_entry(&outer[1], choice_alts, NULL, 0);
	sc_format_asn1_entry(&outer[2], &after, NULL, 0);

	rv = sc_asn1_decode(ctx, outer, data, sizeof(data), NULL, NULL);
	assert_int_equal(rv, SC_ERROR_ASN1_OBJECT_NOT_FOUND);
	assert_int_equal(before, 1);
	assert_int_equal(after, 0);
	assert_false(choice_alts[0].flags & SC_ASN1_PRESENT);
	assert_false(choice_alts[1].flags & SC_ASN1_PRESENT);
}

static void
torture_asn1_decode_optional_choice_malformed(void **state)
{
	sc_context_t *ctx = *state;
	struct sc_object_id oid_val;
	// clang-format off
	struct sc_asn1_entry choice_alts[3] = {
		{ "null_alt",   SC_ASN1_NULL,   SC_ASN1_TAG_NULL,   0, NULL, NULL },
		{ "object_alt", SC_ASN1_OBJECT, SC_ASN1_TAG_OBJECT, 0, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	struct sc_asn1_entry outer[4] = {
		{ "before", SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0,                NULL, NULL },
		{ "choice", SC_ASN1_CHOICE,  0,                   SC_ASN1_OPTIONAL, NULL, NULL },
		{ "after",  SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0,                NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	// clang-format on
	/* INTEGER(1), OID tag with malformed content (0x81 has the multi-byte continuation
	 * bit set but no following byte), INTEGER(2).  A real storage pointer is required on
	 * the OID alternative: with parm=NULL asn1_decode_entry skips content validation and
	 * the TLV is silently consumed.  With parm set, sc_asn1_decode_object_id returns an
	 * error; the inner decoder exits before writing back p/left, so the optional CHOICE
	 * swallows the error and the position is unchanged.  "after" then sees 0x06 (OID tag)
	 * where INTEGER (0x02) was expected → SC_ERROR_ASN1_OBJECT_NOT_FOUND. */
	const u8 data[] = {0x02, 0x01, 0x01, 0x06, 0x01, 0x81, 0x02, 0x01, 0x02};
	int before = 0, after = 0;
	int rv;

	sc_format_asn1_entry(&choice_alts[1], &oid_val, NULL, 0);
	sc_format_asn1_entry(&outer[0], &before, NULL, 0);
	sc_format_asn1_entry(&outer[1], choice_alts, NULL, 0);
	sc_format_asn1_entry(&outer[2], &after, NULL, 0);

	rv = sc_asn1_decode(ctx, outer, data, sizeof(data), NULL, NULL);
	assert_int_equal(rv, SC_ERROR_ASN1_OBJECT_NOT_FOUND);
	assert_int_equal(before, 1);
	assert_int_equal(after, 0);
	assert_false(choice_alts[0].flags & SC_ASN1_PRESENT);
	assert_false(choice_alts[1].flags & SC_ASN1_PRESENT);
}

static void
torture_asn1_decode_optional_choice_end_of_stream(void **state)
{
	sc_context_t *ctx = *state;
	// clang-format off
	struct sc_asn1_entry choice_alts[3] = {
		{ "null_alt",   SC_ASN1_NULL,   SC_ASN1_TAG_NULL,   0, NULL, NULL },
		{ "object_alt", SC_ASN1_OBJECT, SC_ASN1_TAG_OBJECT, 0, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	struct sc_asn1_entry outer[3] = {
		{ "before", SC_ASN1_INTEGER, SC_ASN1_TAG_INTEGER, 0,                NULL, NULL },
		{ "choice", SC_ASN1_CHOICE,  0,                   SC_ASN1_OPTIONAL, NULL, NULL },
		{ NULL, 0, 0, 0, NULL, NULL }
	};
	// clang-format on
	/* INTEGER(1) only — stream ends before the optional CHOICE */
	const u8 data[] = {0x02, 0x01, 0x01};
	int before = 0;
	int rv;

	sc_format_asn1_entry(&outer[0], &before, NULL, 0);
	sc_format_asn1_entry(&outer[1], choice_alts, NULL, 0);

	rv = sc_asn1_decode(ctx, outer, data, sizeof(data), NULL, NULL);
	assert_int_equal(rv, SC_SUCCESS);
	assert_int_equal(before, 1);
	assert_false(choice_alts[0].flags & SC_ASN1_PRESENT);
	assert_false(choice_alts[1].flags & SC_ASN1_PRESENT);
}

int main(void)
{
	int rc;
	// clang-format off
	struct CMUnitTest tests[] = {
		/* read_tag() */
		cmocka_unit_test(torture_asn1_read_tag_eoc),
		/* INTEGER */
		cmocka_unit_test(torture_asn1_integer_zero),
		cmocka_unit_test(torture_asn1_integer_one),
		cmocka_unit_test(torture_asn1_integer_minus_one),
		cmocka_unit_test(torture_asn1_integer_padded_128),
		cmocka_unit_test(torture_asn1_integer_max2),
		cmocka_unit_test(torture_asn1_integer_min2),
		cmocka_unit_test(torture_asn1_integer_max4),
		cmocka_unit_test(torture_asn1_integer_min4),
		cmocka_unit_test(torture_asn1_integer_null),
		cmocka_unit_test(torture_asn1_integer_over),
		cmocka_unit_test(torture_asn1_integer_padded_zero),
		cmocka_unit_test(torture_asn1_integer_padded_one),
		cmocka_unit_test(torture_asn1_integer_padded_minus_one),
		cmocka_unit_test(torture_asn1_integer_padded_127),
		cmocka_unit_test(torture_asn1_integer_negative),
		/* OBJECT ID */
		cmocka_unit_test(torture_asn1_oid_small),
		cmocka_unit_test(torture_asn1_oid_limit),
		cmocka_unit_test(torture_asn1_oid_two_byte),
		cmocka_unit_test(torture_asn1_oid_ecpubkey),
		cmocka_unit_test(torture_asn1_oid_missing),
		cmocka_unit_test(torture_asn1_oid_missing_second),
		cmocka_unit_test(torture_asn1_oid_last_int_max),
		cmocka_unit_test(torture_asn1_oid_first_int_max),
		cmocka_unit_test(torture_asn1_oid_last_32b_overflow),
		cmocka_unit_test(torture_asn1_oid_first_32b_overflow),
		cmocka_unit_test(torture_asn1_oid_non_minimal),
		cmocka_unit_test(torture_asn1_oid_non_minimal_second),
		/* OBJECT ID from text */
		cmocka_unit_test(torture_format_oid_ecpubkey),
		cmocka_unit_test(torture_format_oid_zero_arcs),
		cmocka_unit_test(torture_format_oid_max_arcs),
#if INT_MAX == 2147483647
		cmocka_unit_test(torture_format_oid_int_max),
#endif
		cmocka_unit_test(torture_format_oid_too_many_arcs),
		cmocka_unit_test(torture_format_oid_too_many_arcs_dot),
		cmocka_unit_test(torture_format_oid_far_too_many_arcs),
		cmocka_unit_test(torture_format_oid_int_overflow),
		cmocka_unit_test(torture_format_oid_uint_overflow),
		cmocka_unit_test(torture_format_oid_long_overflow),
		cmocka_unit_test(torture_format_oid_empty_first),
		cmocka_unit_test(torture_format_oid_empty_middle),
		cmocka_unit_test(torture_format_oid_empty_last),
		cmocka_unit_test(torture_format_oid_max_arcs_dot),
		cmocka_unit_test(torture_format_oid_sign_first),
		cmocka_unit_test(torture_format_oid_minus_first),
		cmocka_unit_test(torture_format_oid_space_first),
		cmocka_unit_test(torture_format_oid_sign_later),
		cmocka_unit_test(torture_format_oid_minus_later),
		cmocka_unit_test(torture_format_oid_space_later),
		cmocka_unit_test(torture_format_oid_empty),
		cmocka_unit_test(torture_format_oid_letter_last),
		cmocka_unit_test(torture_format_oid_space_last),
		cmocka_unit_test(torture_format_oid_zero_led_first),
		cmocka_unit_test(torture_format_oid_zero_led_middle),
		cmocka_unit_test(torture_format_oid_zero_led_last),
		cmocka_unit_test(torture_format_oid_zeros_arc),
		/* BIT FIELD */
		cmocka_unit_test(torture_asn1_bit_field_zero),
		cmocka_unit_test(torture_asn1_bit_field_one),
		cmocka_unit_test(torture_asn1_bit_field_uint_max),
		cmocka_unit_test(torture_asn1_bit_field_padding),
		cmocka_unit_test(torture_asn1_bit_field_zero_only),
		cmocka_unit_test(torture_asn1_bit_field_large_unused_bits),
		cmocka_unit_test(torture_asn1_bit_field_too_large),
		cmocka_unit_test(torture_asn1_bit_field_invalid_padding),
		cmocka_unit_test(torture_asn1_bit_field_zero_invalid),
		cmocka_unit_test(torture_asn1_bit_field_empty),
		/* decode_entry(): OCTET STRING */
		cmocka_unit_test_setup_teardown(torture_asn1_decode_entry_octet_string_empty,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_entry_octet_string_short,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_entry_octet_string_unsigned,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_entry_octet_string_pre_allocated,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_entry_octet_string_pre_allocated_truncate,
			setup_sc_context, teardown_sc_context),
		/* decode_entry(): BIT STRING */
		cmocka_unit_test_setup_teardown(torture_asn1_decode_entry_bit_string_empty,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_entry_bit_string_short,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_entry_bit_string_ni,
			setup_sc_context, teardown_sc_context),
		/* put_tag() */
		cmocka_unit_test(torture_asn1_put_tag_short),
		cmocka_unit_test(torture_asn1_put_tag_without_data),
		cmocka_unit_test(torture_asn1_put_tag_long_tag),
		cmocka_unit_test(torture_asn1_put_tag_long_data),
		/* encode() */
		cmocka_unit_test_setup_teardown(torture_asn1_encode_simple,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_encode_unsigned,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_sig_value_rs_to_sequence,
			setup_sc_context, teardown_sc_context),
		/* decode(): optional CHOICE */
		cmocka_unit_test_setup_teardown(torture_asn1_decode_optional_choice_absent,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_optional_choice_present,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_mandatory_choice_absent,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_optional_choice_malformed,
			setup_sc_context, teardown_sc_context),
		cmocka_unit_test_setup_teardown(torture_asn1_decode_optional_choice_end_of_stream,
			setup_sc_context, teardown_sc_context),
	};
	// clang-format on

	rc = cmocka_run_group_tests(tests, NULL, NULL);
	return rc;
}
