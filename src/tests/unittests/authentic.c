/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "torture.h"

#include "libopensc/internal.h"

#include "libopensc/cards.h"

static unsigned int tx_count;
static int last_ins;
static unsigned char last_data[256];
static size_t last_datalen;

static int
mock_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	(void)reader;
	tx_count++;
	last_ins = apdu->ins;
	last_datalen = apdu->datalen <= sizeof(last_data) ? apdu->datalen : sizeof(last_data);
	if (apdu->data && last_datalen > 0)
		memcpy(last_data, apdu->data, last_datalen);
	apdu->sw1 = 0x90;
	apdu->sw2 = 0x00;
	return SC_SUCCESS;
}

static void
init_mock_card(sc_context_t *ctx, sc_reader_t *reader,
		struct sc_reader_operations *reader_ops, sc_card_t *card)
{
	memset(ctx, 0, sizeof(*ctx));
	memset(reader, 0, sizeof(*reader));
	memset(reader_ops, 0, sizeof(*reader_ops));
	memset(card, 0, sizeof(*card));
	reader_ops->transmit = mock_transmit;
	reader->ops = reader_ops;
	card->ctx = ctx;
	card->reader = reader;
	card->type = SC_CARD_TYPE_OBERTHUR_AUTHENTIC_3_2;
	card->ops = sc_get_authentic_driver()->ops;
	tx_count = 0;
	last_ins = -1;
	last_datalen = 0;
	memset(last_data, 0, sizeof(last_data));
}

static sc_file_t *
new_ef_file(unsigned int fid, size_t size)
{
	sc_file_t *file = sc_file_new();

	assert_non_null(file);
	file->type = SC_FILE_TYPE_WORKING_EF;
	file->id = fid;
	file->size = size;
	sc_format_path("3F005015B000", &file->path);
	return file;
}

static void
test_create_file_missing_acl(void **state)
{
	const unsigned int ef_ops[4] = {
			SC_AC_OP_READ,
			SC_AC_OP_DELETE,
			SC_AC_OP_UPDATE,
			SC_AC_OP_RESIZE,
	};
	sc_context_t ctx;
	sc_reader_t reader;
	struct sc_reader_operations reader_ops;
	sc_card_t card;
	size_t present, i;

	(void)state;
	/* Omit each EF ACL in turn: 0 set (READ missing) through 3 set (RESIZE missing). */
	for (present = 0; present < 4; present++) {
		sc_file_t *file = new_ef_file(0xB000, 0x0123);

		init_mock_card(&ctx, &reader, &reader_ops, &card);
		for (i = 0; i < present; i++)
			sc_file_add_acl_entry(file, ef_ops[i], SC_AC_NONE, SC_AC_KEY_REF_NONE);

		assert_int_equal(sc_create_file(&card, file), SC_ERROR_OBJECT_NOT_FOUND);
		assert_int_equal(tx_count, 0);
		sc_file_free(file);
	}
}

static void
test_create_file_short_fci_acls(void **state)
{
	const size_t short_lens[] = {1, 2, 4, 6};
	sc_context_t ctx;
	sc_reader_t reader;
	struct sc_reader_operations reader_ops;
	sc_card_t card;
	size_t i;

	(void)state;
	for (i = 0; i < sizeof(short_lens) / sizeof(short_lens[0]); i++) {
		unsigned char fcp[32] = {
				0x62,
				0,
				0x80,
				0x02,
				0x01,
				0x00,
				0x82,
				0x01,
				0x01,
				0x83,
				0x02,
				0xB0,
				0x00,
				0x86,
				(unsigned char)short_lens[i],
		};
		size_t fcp_len = 15 + short_lens[i];
		sc_file_t *file = sc_file_new();

		assert_non_null(file);
		fcp[1] = (unsigned char)(fcp_len - 2);
		init_mock_card(&ctx, &reader, &reader_ops, &card);

		assert_int_equal(card.ops->process_fci(&card, file, fcp, fcp_len), SC_SUCCESS);
		sc_format_path("3F005015B000", &file->path);
		assert_int_equal(sc_create_file(&card, file), SC_ERROR_OBJECT_NOT_FOUND);
		assert_int_equal(tx_count, 0);
		sc_file_free(file);
	}
}

static void
test_create_file_all_acls(void **state)
{
	const unsigned char expected_fcp[] = {
			0x62,
			0x15,
			0x80,
			0x02,
			0x01,
			0x23,
			0x82,
			0x01,
			0x01,
			0x83,
			0x02,
			0xB0,
			0x00,
			0x86,
			0x08,
			0x00,
			0x00,
			0x00,
			0x00,
			0x00,
			0x01,
			0x00,
			0x40,
	};
	sc_context_t ctx;
	sc_reader_t reader;
	struct sc_reader_operations reader_ops;
	sc_card_t card;
	sc_file_t *file = new_ef_file(0xB000, 0x0123);

	(void)state;
	init_mock_card(&ctx, &reader, &reader_ops, &card);
	sc_file_add_acl_entry(file, SC_AC_OP_READ, SC_AC_NONE, SC_AC_KEY_REF_NONE);
	sc_file_add_acl_entry(file, SC_AC_OP_DELETE, SC_AC_NEVER, SC_AC_KEY_REF_NONE);
	sc_file_add_acl_entry(file, SC_AC_OP_UPDATE, SC_AC_CHV, 1);
	sc_file_add_acl_entry(file, SC_AC_OP_RESIZE, SC_AC_CHV, 7);

	assert_int_equal(sc_create_file(&card, file), SC_SUCCESS);
	assert_int_equal(tx_count, 1);
	assert_int_equal(last_ins, 0xE0);
	assert_int_equal(last_datalen, sizeof(expected_fcp));
	assert_memory_equal(last_data, expected_fcp, sizeof(expected_fcp));
	sc_file_free(file);
}

static void
test_create_file_unsupported_acls(void **state)
{
	const unsigned int bad_refs[2] = {0, 8};
	sc_context_t ctx;
	sc_reader_t reader;
	struct sc_reader_operations reader_ops;
	sc_card_t card;
	sc_file_t *file;
	size_t i;

	(void)state;
	file = new_ef_file(0xB000, 0x0100);
	init_mock_card(&ctx, &reader, &reader_ops, &card);
	sc_file_add_acl_entry(file, SC_AC_OP_READ, SC_AC_UNKNOWN, SC_AC_KEY_REF_NONE);
	sc_file_add_acl_entry(file, SC_AC_OP_DELETE, SC_AC_NONE, SC_AC_KEY_REF_NONE);
	sc_file_add_acl_entry(file, SC_AC_OP_UPDATE, SC_AC_NONE, SC_AC_KEY_REF_NONE);
	sc_file_add_acl_entry(file, SC_AC_OP_RESIZE, SC_AC_NONE, SC_AC_KEY_REF_NONE);
	assert_int_equal(sc_create_file(&card, file), SC_ERROR_NOT_SUPPORTED);
	assert_int_equal(tx_count, 0);
	sc_file_free(file);

	for (i = 0; i < 2; i++) {
		file = new_ef_file(0xB000, 0x0100);
		init_mock_card(&ctx, &reader, &reader_ops, &card);
		sc_file_add_acl_entry(file, SC_AC_OP_READ, SC_AC_NONE, SC_AC_KEY_REF_NONE);
		sc_file_add_acl_entry(file, SC_AC_OP_DELETE, SC_AC_NONE, SC_AC_KEY_REF_NONE);
		sc_file_add_acl_entry(file, SC_AC_OP_UPDATE, SC_AC_CHV, bad_refs[i]);
		sc_file_add_acl_entry(file, SC_AC_OP_RESIZE, SC_AC_NONE, SC_AC_KEY_REF_NONE);
		assert_int_equal(sc_create_file(&card, file), SC_ERROR_NOT_SUPPORTED);
		assert_int_equal(tx_count, 0);
		sc_file_free(file);
	}
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(test_create_file_missing_acl),
			cmocka_unit_test(test_create_file_short_fci_acls),
			cmocka_unit_test(test_create_file_all_acls),
			cmocka_unit_test(test_create_file_unsupported_acls),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
