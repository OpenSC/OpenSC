/*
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
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#if defined(ENABLE_SM) && defined(ENABLE_OPENPACE)

#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "asn1.h"
#include "common/compat_strlcat.h"
#include "internal.h"
#include "opensc.h"
#include "sm/sm-eac.h"

static const struct sc_card_operations *iso_ops = NULL;
static struct sc_card_operations lteid_ops;

static struct sc_card_driver lteid_drv = {
		"Lithuanian eID card (asmens tapatybės kortelė)", "lteid",
		&lteid_ops, NULL, 0, NULL};

#define DRVDATA(card)	 ((struct lteid_drv_data *)((card)->drv_data))
#define LTEID_CAN_LENGTH 6

struct lteid_drv_data {
	unsigned char pace;
	unsigned char pace_pin_ref;
	unsigned char can[LTEID_CAN_LENGTH];
	unsigned char can_from_cache;
};

static int
lteid_get_can_cache_path(sc_card_t *card, char *buf, size_t buf_len)
{
	int r = sc_get_cache_dir(card->ctx, buf, buf_len);
	if (r != SC_SUCCESS) {
		return r;
	}

#ifdef _WIN32
	strlcat(buf, "\\", buf_len);
#else
	strlcat(buf, "/", buf_len);
#endif

	strlcat(buf, "lteid_can", buf_len);
	return SC_SUCCESS;
}

static FILE *
lteid_create_can_cache(const char *path)
{
#ifdef _WIN32
	/* the profile directory ACL already restricts access to the user */
	return fopen(path, "w");
#else
	FILE *f;
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);

	if (fd < 0) {
		return NULL;
	}
	/* O_CREAT does not change the mode of an existing file */
	(void)fchmod(fd, S_IRUSR | S_IWUSR);
	f = fdopen(fd, "w");
	if (f == NULL) {
		close(fd);
	}
	return f;
#endif
}

static int
lteid_get_cached_can(sc_card_t *card, unsigned char *can)
{
	char path[PATH_MAX];
	FILE *fd;

	if (!can)
		return 0;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	if (lteid_get_can_cache_path(card, path, sizeof(path)) != SC_SUCCESS) {
		LOG_FUNC_RETURN(card->ctx, 0);
	}

	fd = fopen(path, "r");

	if (!fd) {
		LOG_FUNC_RETURN(card->ctx, 0);
	}

	if (LTEID_CAN_LENGTH != fread(can, 1, LTEID_CAN_LENGTH, fd)) {
		fclose(fd);
		LOG_FUNC_RETURN(card->ctx, 0);
	}

	fclose(fd);

	LOG_FUNC_RETURN(card->ctx, 1);
}

static int
lteid_cache_can(sc_card_t *card, const unsigned char *can, size_t can_len)
{
	int rv;
	char path[PATH_MAX];
	FILE *fd;
	size_t written;

	if (!can || can_len != LTEID_CAN_LENGTH)
		return SC_ERROR_INVALID_ARGUMENTS;

	rv = lteid_get_can_cache_path(card, path, sizeof(path));
	if (rv != SC_SUCCESS) {
		return rv;
	}

	fd = lteid_create_can_cache(path);

	if (!fd && errno == ENOENT) {
		if ((rv = sc_make_cache_dir(card->ctx)) < 0)
			return rv;

		fd = lteid_create_can_cache(path);
	}

	if (!fd) {
		return SC_ERROR_INTERNAL;
	}

	written = fwrite(can, 1, LTEID_CAN_LENGTH, fd);
	/* buffered data is written when the file is closed */
	if (fclose(fd) != 0 || written != LTEID_CAN_LENGTH) {
		return SC_ERROR_INTERNAL;
	}

	return SC_SUCCESS;
}

static int
lteid_clear_cached_can(sc_card_t *card)
{
	char path[PATH_MAX];

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	if (lteid_get_can_cache_path(card, path, sizeof(path)) != SC_SUCCESS) {
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INTERNAL);
	}

	if (unlink(path) != 0 && errno != ENOENT) {
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INTERNAL);
	}

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int
lteid_get_can(sc_card_t *card, struct sc_establish_pace_channel_input *pace_input)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	struct lteid_drv_data *drv_data = DRVDATA(card);
	int got_can = 0;

	drv_data->can_from_cache = 0;

	// Try env variables first
	const char *can_from_env = getenv("LTEID_CAN");
	if (can_from_env && strlen(can_from_env) == LTEID_CAN_LENGTH) {
		got_can = 1;
		memcpy(drv_data->can, can_from_env, LTEID_CAN_LENGTH);
	}

	// Try getting one from the cache
	if (!got_can && lteid_get_cached_can(card, drv_data->can)) {
		got_can = 1;
		drv_data->can_from_cache = 1;
	}

	// Finally see if there is a default in configuration
	if (!got_can) {
		const char *can_from_config = NULL;

		for (size_t i = 0; card->ctx->conf_blocks[i]; ++i) {
			scconf_block **blocks = scconf_find_blocks(card->ctx->conf, card->ctx->conf_blocks[i], "card_driver", "lteid");
			if (!blocks)
				continue;
			for (size_t j = 0; blocks[j]; ++j)
				if ((can_from_config = scconf_get_str(blocks[j], "can", NULL)))
					break;
			free(blocks);
		}

		if (can_from_config && strlen(can_from_config) == LTEID_CAN_LENGTH) {
			got_can = 1;
			memcpy(drv_data->can, can_from_config, LTEID_CAN_LENGTH);
		}
	}

	if (!got_can) {
		sc_log(card->ctx, "Missing or invalid CAN. 6 digits required.");
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_UNKNOWN);
	}

	pace_input->pin_id = SC_PACE_PIN_ID_CAN;
	pace_input->pin = drv_data->can;
	pace_input->pin_length = LTEID_CAN_LENGTH;

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int
lteid_perform_pace(struct sc_card *card, const int ref, const unsigned char *pin, size_t pinlen, int *tries_left)
{
	int rv;

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	struct lteid_drv_data *drv_data = DRVDATA(card);
	struct sc_establish_pace_channel_input pace_input = {0};

	if (drv_data->pace) {
		sc_sm_stop(card);
		drv_data->pace = 0;
		drv_data->pace_pin_ref = 0;
	}

	if (ref == SC_PACE_PIN_ID_CAN && !pin) {
		if (SC_SUCCESS != lteid_get_can(card, &pace_input)) {
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_UNKNOWN);
		}
	} else {
		pace_input.pin_id = ref;
		pace_input.pin = pin;
		pace_input.pin_length = pinlen;
	}

	rv = perform_pace(card, pace_input, NULL, EAC_TR_VERSION_2_02);
	if (rv != SC_SUCCESS) {
		sc_log(card->ctx, "Error performing PACE for pin ref 0x%02x.", ref);

		drv_data->pace = 0;
		drv_data->pace_pin_ref = 0;

		// Special case after entering incorrect PACE PIN twice. Card locks with 1 PIN attempt remaining.
		if (ref == SC_PACE_PIN_ID_PIN && rv == SC_ERROR_NO_CARD_SUPPORT) {
			rv = SC_ERROR_AUTH_METHOD_BLOCKED;
		}

		// When CAN code authentication fails and CAN code comes from cache - clear it.
		// We don't want to make multiple attempts if code is wrong. User should run lteid-tool
		// again to set up the card.
		if (ref == SC_PACE_PIN_ID_CAN && drv_data->can_from_cache && rv != SC_ERROR_INTERNAL) {
			lteid_clear_cached_can(card);
			drv_data->can_from_cache = 0;
		}

		LOG_FUNC_RETURN(card->ctx, rv);
	}

	// If caller provided CAN is valid - cache it.
	if (ref == SC_PACE_PIN_ID_CAN && pin) {
		lteid_cache_can(card, pin, pinlen);
	}

	// Track PACE status
	drv_data->pace = 1;
	drv_data->pace_pin_ref = ref;

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int
lteid_unlock(sc_card_t *card)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	if (SC_SUCCESS != lteid_perform_pace(card, SC_PACE_PIN_ID_CAN, NULL, 0, NULL)) {
		sc_log(card->ctx, "Unlock with CAN code failed. No CAN found in environment, opensc.conf nor cache.");
	}

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int
lteid_init(sc_card_t *card)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);
	int rv;

	struct lteid_drv_data *drv_data = calloc(1, sizeof(struct lteid_drv_data));

	if (drv_data == NULL)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_OUT_OF_MEMORY);

	drv_data->pace = 0;
	drv_data->pace_pin_ref = 0;
	card->drv_data = drv_data;

	memset(&card->sm_ctx, 0, sizeof card->sm_ctx);

	card->max_send_size = 65535;
	card->max_recv_size = 65535;
	card->caps |= SC_CARD_CAP_ISO7816_PIN_INFO | SC_CARD_CAP_APDU_EXT;

	_sc_card_add_ec_alg(card, 384, SC_ALGORITHM_ECDSA_HASH_NONE | SC_ALGORITHM_ECDSA_RAW, 0, NULL);

	rv = sc_enum_apps(card);
	LOG_TEST_RET(card->ctx, rv, "Enumerate apps failed");

	rv = lteid_unlock(card);
	LOG_TEST_RET(card->ctx, rv, "Unlock card failed");

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int
lteid_finish(sc_card_t *card)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	sc_sm_stop(card);

	if (card->drv_data) {
		sc_mem_clear(card->drv_data, sizeof(struct lteid_drv_data));
		free(card->drv_data);
		card->drv_data = NULL;
	}

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int
lteid_logout(sc_card_t *card)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	sc_sm_stop(card);

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int
lteid_pin_cmd_verify(struct sc_card *card, struct sc_pin_cmd_data *data)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	int rv;

	// Authentication key refers to PACE PIN -> 0x03
	// Meanwhile, signing key refers to PIN.QES -> 0x81. This pin is verifiable via regular iso7816 cmd verify call.
	switch (data->pin_reference) {
	case SC_PACE_PIN_ID_CAN:
	case SC_PACE_PIN_ID_PIN:
	case SC_PACE_PIN_ID_PUK:
		rv = lteid_perform_pace(card, data->pin_reference, data->pin1.data, data->pin1.len, &data->pin1.tries_left);
		break;
	default:
		rv = iso_ops->pin_cmd(card, data);
		break;
	}

	LOG_FUNC_RETURN(card->ctx, rv);
}

static int
lteid_pin_cmd_get_info(struct sc_card *card, struct sc_pin_cmd_data *data)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	struct lteid_drv_data *drv_data = DRVDATA(card);
	int rv;

	// PACE CAN code info: as far as we know there's no limit to CAN verification attempts
	if (data->pin_reference == SC_PACE_PIN_ID_CAN) {
		data->pin1.max_tries = -1;
		data->pin1.tries_left = -1;

		LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
	}

	// PACE PIN and PUK codes: max and remaining attempts are stored in ACE3 and ACE4 files.
	if (data->pin_reference == SC_PACE_PIN_ID_PIN || data->pin_reference == SC_PACE_PIN_ID_PUK) {
		struct sc_apdu apdu;
		unsigned char buf[0xbe] = {0};
		u8 id[] = {0xac, 0x00};
		size_t taglen = 0;

		switch (data->pin_reference) {
		case SC_PACE_PIN_ID_PIN:
			id[1] = 0xe3;
			break;
		case SC_PACE_PIN_ID_PUK:
			id[1] = 0xe4;
			break;
		default:
			break;
		}

		sc_format_apdu_ex(&apdu, 0x00, 0xa4, 0x00, 0x04, id, sizeof(id), buf, sizeof(buf));

		rv = sc_transmit_apdu(card, &apdu);
		LOG_TEST_RET(card->ctx, rv, "APDU transmit failed");

		const u8 *tag = sc_asn1_find_tag(card->ctx, buf, apdu.resplen, 0x62, &taglen);
		tag = sc_asn1_find_tag(card->ctx, tag, taglen, 0xa5, &taglen);
		tag = sc_asn1_find_tag(card->ctx, tag, taglen, 0xa2, &taglen);
		tag = sc_asn1_find_tag(card->ctx, tag, taglen, 0xa3, &taglen);
		tag = sc_asn1_find_tag(card->ctx, tag, taglen, 0x82, &taglen);

		if (tag && taglen == 2) {
			data->pin1.tries_left = tag[0];
			data->pin1.max_tries = tag[1];
		} else {
			LOG_FUNC_RETURN(card->ctx, SC_ERROR_OBJECT_NOT_FOUND);
		}

		if (drv_data->pace_pin_ref == data->pin_reference) {
			data->pin1.logged_in = SC_PIN_STATE_LOGGED_IN;
		} else {
			data->pin1.logged_in = SC_PIN_STATE_LOGGED_OUT;
		}

		LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
	}

	// PIN.QES is a regular iso7816 pin
	if (data->pin_reference == 0x81) {
		rv = iso_ops->pin_cmd(card, data);
		LOG_FUNC_RETURN(card->ctx, rv);
	}

	LOG_FUNC_RETURN(card->ctx, SC_ERROR_OBJECT_NOT_FOUND);
}

static int
lteid_pin_cmd_unblock(struct sc_card *card, struct sc_pin_cmd_data *data)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	int rv;

	// PACE PIN for unblocking command is known as pin ref 0x07
	if (data->pin_reference == SC_PACE_PIN_ID_PIN) {
		struct sc_pin_cmd_data with_changed_pin_ref = *data;

		with_changed_pin_ref.pin_reference = 0x07;
		rv = iso_ops->pin_cmd(card, &with_changed_pin_ref);
		LOG_FUNC_RETURN(card->ctx, rv);
	}

	// PIN.QES is a regular iso7816 pin
	if (data->pin_reference == 0x81) {
		rv = iso_ops->pin_cmd(card, data);
		LOG_FUNC_RETURN(card->ctx, rv);
	}

	LOG_FUNC_RETURN(card->ctx, SC_ERROR_OBJECT_NOT_FOUND);
}

static int
lteid_pin_cmd_change(struct sc_card *card, struct sc_pin_cmd_data *data)
{
	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	int rv;

	// PACE PIN for unblocking command is known as pin ref 0x07
	if (data->pin_reference == SC_PACE_PIN_ID_PIN) {
		struct sc_pin_cmd_data with_changed_pin_ref = *data;

		with_changed_pin_ref.pin_reference = 0x07;
		rv = iso_ops->pin_cmd(card, &with_changed_pin_ref);
		LOG_FUNC_RETURN(card->ctx, rv);
	}

	// PIN.QES is a regular iso7816 pin
	if (data->pin_reference == 0x81) {
		rv = iso_ops->pin_cmd(card, data);
		LOG_FUNC_RETURN(card->ctx, rv);
	}

	LOG_FUNC_RETURN(card->ctx, SC_ERROR_OBJECT_NOT_FOUND);
}

static int
lteid_pin_cmd(struct sc_card *card, struct sc_pin_cmd_data *data)
{
	int rv;

	if (!data)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_ARGUMENTS);

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	switch (data->cmd) {
	case SC_PIN_CMD_VERIFY:
		rv = lteid_pin_cmd_verify(card, data);
		break;
	case SC_PIN_CMD_GET_INFO:
		rv = lteid_pin_cmd_get_info(card, data);
		break;
	case SC_PIN_CMD_UNBLOCK:
		rv = lteid_pin_cmd_unblock(card, data);
		break;
	case SC_PIN_CMD_CHANGE:
		rv = lteid_pin_cmd_change(card, data);
		break;
	default:
		rv = SC_ERROR_NOT_SUPPORTED;
		break;
	}

	LOG_FUNC_RETURN(card->ctx, rv);
}

static int
lteid_set_security_env(struct sc_card *card, const struct sc_security_env *env, int se_num)
{
	struct sc_apdu apdu;
	u8 sdata[3];
	int rv;

	LOG_FUNC_CALLED(card->ctx);

	if (env == NULL || env->key_ref_len != 1)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INTERNAL);

	sc_log(card->ctx, "algo: %lu operation: %d keyref: %d", env->algorithm, env->operation, env->key_ref[0]);

	if (env->algorithm != SC_ALGORITHM_EC || env->operation != SC_SEC_OPERATION_SIGN)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_SUPPORTED);

	sdata[0] = 0x84;
	sdata[1] = 0x01;
	sdata[2] = env->key_ref[0];
	sc_format_apdu_ex(&apdu, 0x00, 0x22, 0x41, 0xB6, sdata, sizeof(sdata), NULL, 0);

	rv = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, rv, "APDU transmit failed");

	rv = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, rv, "SET SECURITY ENV failed");

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

static int
lteid_compute_signature(struct sc_card *card, const u8 *data, size_t data_len, u8 *out, size_t outlen)
{
	int rv;

	if (!data || !out)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_ARGUMENTS);

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	// Usually this is called with 104 bytes buffer. But we expect card to return 96 byte hash.
	if (outlen < 96)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_BUFFER_TOO_SMALL);

	memset(out, 0, outlen);

	rv = iso_ops->compute_signature(card, data, data_len, out, 96);

	LOG_FUNC_RETURN(card->ctx, rv);
}

static int
lteid_process_fci(struct sc_card *card, struct sc_file *file, const u8 *buf, size_t buflen)
{
	int rv;

	if (!file || !buf)
		LOG_FUNC_RETURN(card->ctx, SC_ERROR_INVALID_ARGUMENTS);

	SC_FUNC_CALLED(card->ctx, SC_LOG_DEBUG_VERBOSE);

	rv = iso_ops->process_fci(card, file, buf, buflen);

	if (rv != SC_SUCCESS) {
		LOG_FUNC_RETURN(card->ctx, rv);
	}

	// Card reports most of the file size as 0, even if they're not empty.
	// This confuses PKCS#15 loader, and it fails to load/init keys/certs/pins/etc.
	// As a quick workaround - lets report size to be something large enough to fit any object.
	if (file->size == 0) {
		file->size = 2048;
	}

	LOG_FUNC_RETURN(card->ctx, SC_SUCCESS);
}

struct sc_card_driver *
sc_get_lteid_driver(void)
{
	struct sc_card_driver *iso_drv = sc_get_iso7816_driver();

	if (iso_ops == NULL)
		iso_ops = iso_drv->ops;

	lteid_ops = *iso_ops;
	lteid_ops.init = lteid_init;
	lteid_ops.finish = lteid_finish;
	lteid_ops.set_security_env = lteid_set_security_env;
	lteid_ops.compute_signature = lteid_compute_signature;
	lteid_ops.pin_cmd = lteid_pin_cmd;
	lteid_ops.logout = lteid_logout;
	lteid_ops.process_fci = lteid_process_fci;

	return &lteid_drv;
}

#else

#include "opensc.h"

struct sc_card_driver *
sc_get_lteid_driver(void)
{
	return NULL;
}

#endif
