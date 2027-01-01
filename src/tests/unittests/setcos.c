/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "torture.h"

#include "libopensc/internal.h"

#include "libopensc/cards.h"

static int
mock_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	function_called();
	apdu->sw1 = 0x90;
	apdu->sw2 = 0x00;
	return SC_SUCCESS;
}

/* Create the file and check the access conditions that are sent to the card */
static void
assert_create_file(sc_file_t *file, int result, const u8 expected[6])
{
	struct sc_reader_operations reader_ops = {.transmit = mock_transmit};
	sc_reader_t reader = {.ops = &reader_ops};
	sc_context_t ctx = {0};
	sc_card_t card = {.ctx = &ctx, .reader = &reader, .type = SC_CARD_TYPE_SETCOS_GENERIC};

	card.ops = sc_get_setcos_driver()->ops;
	if (result == SC_SUCCESS)
		expect_function_call(mock_transmit);
	assert_int_equal(sc_create_file(&card, file), result);
	if (result == SC_SUCCESS) {
		assert_int_equal(file->sec_attr_len, 6);
		assert_memory_equal(file->sec_attr, expected, 6);
	} else {
		assert_int_equal(file->sec_attr_len, 0);
	}
	sc_file_free(file);
}

static sc_file_t *
new_file(unsigned int type)
{
	sc_file_t *file = sc_file_new();

	assert_non_null(file);
	file->type = type;
	return file;
}

/* Only the operations encoded for the corresponding file type are required. */
static const unsigned int file_types[] = {
		SC_FILE_TYPE_WORKING_EF, SC_FILE_TYPE_INTERNAL_EF, SC_FILE_TYPE_DF};
static const unsigned int file_ops[][6] = {
		{SC_AC_OP_READ,	  SC_AC_OP_UPDATE, SC_AC_OP_WRITE,
		 SC_AC_OP_ERASE,  SC_AC_OP_REHABILITATE, SC_AC_OP_INVALIDATE},
		{SC_AC_OP_READ,	  SC_AC_OP_UPDATE, SC_AC_OP_WRITE,
		 SC_AC_OP_ERASE,  SC_AC_OP_REHABILITATE, SC_AC_OP_INVALIDATE},
		{SC_AC_OP_SELECT, SC_AC_OP_LOCK,   SC_AC_OP_DELETE,
		 SC_AC_OP_CREATE, SC_AC_OP_REHABILITATE, SC_AC_OP_INVALIDATE}
};

static void
test_create_file_no_acl(void **state)
{
	size_t type;

	for (type = 0; type < ARRAY_SIZE(file_types); type++)
		assert_create_file(new_file(file_types[type]), SC_ERROR_INVALID_ARGUMENTS, NULL);
}

static void
test_create_file_missing_acl(void **state)
{
	size_t type, missing, op;

	for (type = 0; type < ARRAY_SIZE(file_types); type++) {
		for (missing = 0; missing < ARRAY_SIZE(file_ops[type]); missing++) {
			sc_file_t *file = new_file(file_types[type]);

			for (op = 0; op < ARRAY_SIZE(file_ops[type]); op++) {
				if (op != missing)
					sc_file_add_acl_entry(file, file_ops[type][op], SC_AC_NONE, SC_AC_KEY_REF_NONE);
			}
			assert_create_file(file, SC_ERROR_INVALID_ARGUMENTS, NULL);
		}
	}
}

static void
test_create_file_all_acls(void **state)
{
	const u8 expected[6] = {0x00, 0x01, 0x02, 0x04, 0x0F, 0x00};
	const unsigned int methods[6] = {
			SC_AC_NONE, SC_AC_CHV, SC_AC_CHV, SC_AC_TERM, SC_AC_NEVER, SC_AC_UNKNOWN};
	const unsigned int refs[6] = {
			SC_AC_KEY_REF_NONE, 1, 2, SC_AC_KEY_REF_NONE, SC_AC_KEY_REF_NONE, SC_AC_KEY_REF_NONE};
	size_t type, op;

	for (type = 0; type < ARRAY_SIZE(file_types); type++) {
		sc_file_t *file = new_file(file_types[type]);

		for (op = 0; op < ARRAY_SIZE(file_ops[type]); op++)
			sc_file_add_acl_entry(file, file_ops[type][op], methods[op], refs[op]);
		assert_create_file(file, SC_SUCCESS, expected);
	}
}

static void
test_create_file_sec_attr(void **state)
{
	const u8 expected[6] = {0x0F, 0x01, 0x02, 0x04, 0x0F, 0x00};
	size_t type;

	for (type = 0; type < ARRAY_SIZE(file_types); type++) {
		sc_file_t *file = new_file(file_types[type]);

		sc_file_set_sec_attr(file, expected, sizeof(expected));
		assert_create_file(file, SC_SUCCESS, expected);
	}
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(test_create_file_no_acl),
			cmocka_unit_test(test_create_file_missing_acl),
			cmocka_unit_test(test_create_file_all_acls),
			cmocka_unit_test(test_create_file_sec_attr),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
