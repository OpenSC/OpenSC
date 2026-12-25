/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * pkcs11-hotplug.c: Test detection of changed cards and readers in the PKCS#11 module
 *
 * The PKCS#11 module is loaded with the simulated PC/SC library from
 * fake-pcsc.c, so neither a reader nor a running PC/SC service is needed.
 */
#include "torture.h"

#include "common/libscdl.h"
#include "fake-pcsc.h"
#include "pkcs11/pkcs11.h"

#ifdef __APPLE__
int
main(void)
{
	/* The PC/SC framework in macOS has a different API, which is not simulated */
	return 77;
}
#else

#define CONF_FILE "pkcs11-hotplug-test.conf"
/* More than the number of attempts in card_detect() */
#define ROUNDS	  10

static void *pcsc_handle, *module_handle;
static const fake_pcsc_control_t *pcsc;
static CK_FUNCTION_LIST_PTR p11;

static int
setup_module(void **state)
{
	fake_pcsc_get_control_t get_control;
	CK_C_GetFunctionList get_function_list;
	FILE *f = fopen(CONF_FILE, "w");

	assert_non_null(f);
	assert_true(fprintf(f, "app default {\n"
			       "	reader_drivers = pcsc;\n"
			       "	card_drivers = default;\n"
			       "	enable_default_driver = true;\n"
			       "	reader_driver pcsc {\n"
			       "		provider_library = \"%s\";\n"
			       "	}\n"
			       "	framework pkcs15 {\n"
			       "		use_file_caching = no;\n"
			       "	}\n"
			       "}\n",
				    FAKE_PCSC_PATH) > 0);
	assert_int_equal(fclose(f), 0);
	assert_int_equal(setenv("OPENSC_CONF", CONF_FILE, 1), 0);

	pcsc_handle = sc_dlopen(FAKE_PCSC_PATH);
	assert_non_null(pcsc_handle);
	get_control = (fake_pcsc_get_control_t)sc_dlsym(pcsc_handle, "fake_pcsc_get_control");
	assert_non_null(get_control);
	pcsc = get_control();

	module_handle = sc_dlopen(PKCS11_MODULE_PATH);
	assert_non_null(module_handle);
	get_function_list = (CK_C_GetFunctionList)sc_dlsym(module_handle, "C_GetFunctionList");
	assert_non_null(get_function_list);
	assert_int_equal(get_function_list(&p11), CKR_OK);
	return 0;
}

static int
teardown_module(void **state)
{
	sc_dlclose(module_handle);
	sc_dlclose(pcsc_handle);
	remove(CONF_FILE);
	return 0;
}

static int
setup(void **state)
{
	pcsc->reset();
	assert_int_equal(p11->C_Initialize(NULL), CKR_OK);
	return 0;
}

static int
teardown(void **state)
{
	assert_int_equal(p11->C_Finalize(NULL), CKR_OK);
	return 0;
}

/* Verify that the module sees just the token with the given label or no token when it is NULL */
static void
assert_token(const char *label)
{
	CK_SLOT_ID slots[4];
	CK_ULONG count = 0;
	CK_TOKEN_INFO info = {0};
	char expected[sizeof(info.label) + 1];

	assert_int_equal(p11->C_GetSlotList(CK_TRUE, NULL, &count), CKR_OK);
	count = sizeof(slots) / sizeof(slots[0]);
	assert_int_equal(p11->C_GetSlotList(CK_TRUE, slots, &count), CKR_OK);
	if (pcsc->queries() >= FAKE_PCSC_MAX_QUERIES)
		fail_msg("The card detection ended up in an endless loop");

	if (label == NULL) {
		assert_int_equal(count, 0);
		return;
	}
	assert_int_equal(count, 1);
	assert_int_equal(p11->C_GetTokenInfo(slots[0], &info), CKR_OK);
	snprintf(expected, sizeof(expected), "%-*s", (int)sizeof(info.label), label);
	assert_memory_equal(info.label, expected, sizeof(info.label));
}

/* The application notices both the removal and the insertion, see
 * https://github.com/OpenSC/OpenSC/issues/3963 */
static void
torture_card_removed_and_inserted(void **state)
{
	char label[] = "card 0";

	for (int i = 0; i < ROUNDS; i++) {
		label[5] = '0' + i;
		pcsc->insert_card(label);
		assert_token(label);
		pcsc->remove_card();
		assert_token(NULL);
	}
}

/* The card is replaced by a different one while the application does not call the module */
static void
torture_card_swapped(void **state)
{
	char label[] = "card 0";

	for (int i = 0; i < ROUNDS; i++) {
		label[5] = '0' + i;
		pcsc->insert_card(label);
		assert_token(label);
	}
}

/* Reattaching the reader invalidates the card handle, so it can not be even
 * disconnected. When the driver keeps using it, the next inserted card is
 * reported as changed over and over again, see
 * https://github.com/OpenSC/OpenSC/pull/2803 */
static void
torture_reader_reattached(void **state)
{
	char label[] = "card 0";

	pcsc->insert_card("first card");
	assert_token("first card");

	for (int i = 0; i < ROUNDS; i++) {
		label[5] = '0' + i;
		pcsc->replug_reader();
		assert_token(NULL);
		pcsc->insert_card(label);
		assert_token(label);
	}
}

int
main(void)
{
	const struct CMUnitTest tests[] = {
			cmocka_unit_test_setup_teardown(torture_card_removed_and_inserted, setup, teardown),
			cmocka_unit_test_setup_teardown(torture_card_swapped, setup, teardown),
			cmocka_unit_test_setup_teardown(torture_reader_reattached, setup, teardown),
	};

	return cmocka_run_group_tests(tests, setup_module, teardown_module);
}
#endif /* __APPLE__ */
