/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "libopensc/card-idprime.c"
#include "torture.h"

static const u8 *file_data;
static size_t file_size;
static size_t read_limit;
static unsigned int reads;

static int
read_fixture(sc_card_t *card, unsigned int offset, u8 *buf, size_t count, unsigned long *flags)
{
	assert_true(offset <= file_size);
	assert_true(count <= file_size - offset);
	count = MIN(count, read_limit);
	memcpy(buf, file_data + offset, count);
	reads++;
	return (int)count;
}

static void
check_container_index(int type, const char *decimal_cert, int expected_key)
{
	struct sc_card_operations ops = {0};
	sc_context_t ctx = {0};
	sc_card_t card = {0};
	idprime_private_data_t *priv = idprime_new_private_data();
	u8 containers[11 * CONTAINER_OBJ_LEN] = {0};
	u8 index[1 + 2 * 21] = {2};
	const idprime_object_t *object;

	assert_non_null(priv);
	card.ctx = &ctx;
	ops.read_binary = read_fixture;
	iso_ops = &ops;
	containers[0] = 'A';
	containers[10 * CONTAINER_OBJ_LEN] = 'B';
	file_data = containers;
	file_size = sizeof(containers);
	read_limit = 256;
	reads = 0;
	assert_int_equal(idprime_process_containermap(&card, priv, sizeof(containers)), SC_SUCCESS);
	assert_int_equal(reads, 4);
	assert_int_equal(list_size(&priv->containers), 2);

	memcpy(index + 1 + 4, "kxc0f", 5);
	memcpy(index + 1 + 12, "mscp", 4);
	memcpy(index + 22 + 4, decimal_cert, 5);
	memcpy(index + 22 + 12, "mscp", 4);
	file_data = index;
	file_size = sizeof(index);
	priv->keyrefmap_status = SC_ERROR_FILE_NOT_FOUND;
	card.type = type;
	assert_int_equal(idprime_process_index(&card, priv, sizeof(index)), SC_SUCCESS);
	assert_int_equal(list_size(&priv->pki_list), 2);
	object = list_get_at(&priv->pki_list, 0);
	assert_int_equal(object->fd, 1);
	assert_false(object->valid_key_ref);
	assert_int_equal(object->key_reference, -1);
	object = list_get_at(&priv->pki_list, 1);
	assert_int_equal(object->fd, 2);
	assert_true(object->valid_key_ref);
	assert_int_equal(object->key_reference, expected_key);

	idprime_free_private_data(priv);
	iso_ops = NULL;
}

static void
test_840_fallback(void **state)
{
	check_container_index(SC_CARD_TYPE_IDPRIME_840, "kxc00", 0xf7);
}

static void
test_930_exchange(void **state)
{
	check_container_index(SC_CARD_TYPE_IDPRIME_930, "kxc10", 0x24);
}

static void
check_pin_roles(int first_pin, int second_pin)
{
	idprime_private_data_t *priv = idprime_new_private_data();
	idprime_keyref_t row = {.index = 1, .pin_index = first_pin, .key_reference = 0xf6};
	const idprime_keyref_t *key;

	assert_non_null(priv);
	assert_int_equal(idprime_add_keyref_to_list(&priv->keyrefmap, &row), SC_SUCCESS);
	key = idprime_840_user_keyref(&priv->keyrefmap, row.index);
	if (first_pin == 1) {
		assert_non_null(key);
		assert_int_equal(key->key_reference, row.key_reference);
	} else {
		assert_null(key);
	}
	row.pin_index = second_pin;
	row.key_reference++;
	assert_int_equal(idprime_add_keyref_to_list(&priv->keyrefmap, &row), SC_SUCCESS);
	assert_null(idprime_840_user_keyref(&priv->keyrefmap, row.index));
	idprime_free_private_data(priv);
}

static void
test_840_pin_roles(void **state)
{
	check_pin_roles(1, 3);
	check_pin_roles(3, 1);
	check_pin_roles(1, 1);
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test(test_840_fallback),
			cmocka_unit_test(test_840_pin_roles),
			cmocka_unit_test(test_930_exchange),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
