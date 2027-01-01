/*
 * pkcs15-cie.c: PKCS#15 emulation for the Italian CIE 3.0 card.
 *
 * Copyright (C) 2026  Giuseppe Marino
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
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

/*
 * CIE 3.0 - Specifiche Chip, section 6.12 and Annex A. Reading EF.Cert_CIE
 * (1003) requires secure messaging and PIN verification. Associate both
 * private objects with the same PIN so PKCS#11 exposes them after login.
 * The certificate and signing key share an object ID for key lookup.
 *
 * The driver selects DF.CIE by AID during the handshake. PKCS#15 uses
 * 3F00 as the logical root for the local PIN and PUK. Selecting this
 * root sends no APDU. For 3F001003 the driver selects EF.Cert_CIE by
 * its FID (1003), not its short file identifier (SFI 03, Annex A).
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdlib.h>
#include <string.h>

#include "internal.h"

#include "cards.h"
#include "cie.h"
#include "common/compat_strlcpy.h"
#include "pkcs15.h"

static const struct sc_pkcs15_id cie_auth_id = {{CIE_AUTH_ID}, 1};
static const struct sc_pkcs15_id cie_puk_id = {{CIE_PUK_ID}, 1};
static const struct sc_pkcs15_id cie_cert_id = {{CIE_CERT_ID}, 1};

static int
cie_add_certificate(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_cert_info cert_info;
	struct sc_pkcs15_object cert_obj;
	int rv;

	memset(&cert_info, 0, sizeof(cert_info));
	memset(&cert_obj, 0, sizeof(cert_obj));
	cert_info.id = cie_cert_id;
	sc_format_path("3F001003", &cert_info.path);
	cert_obj.auth_id = cie_auth_id;
	cert_obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;
	strlcpy(cert_obj.label, "CIE Authentication Certificate",
			sizeof(cert_obj.label));

	rv = sc_pkcs15emu_add_x509_cert(p15card, &cert_obj, &cert_info);
	LOG_TEST_RET(p15card->card->ctx, rv, "cannot add CIE certificate");
	return SC_SUCCESS;
}

static int
cie_add_private_key(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_prkey_info key_info;
	struct sc_pkcs15_object key_obj;
	int rv;

	memset(&key_info, 0, sizeof(key_info));
	memset(&key_obj, 0, sizeof(key_obj));
	key_info.id = cie_cert_id;
	key_info.native = 1;
	/* Leave path empty. MSE selects the key by reference. */
	key_info.key_reference = CIE_SIGN_KEY_REF;
	key_info.modulus_length = 2048;
	key_info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;
	key_obj.auth_id = cie_auth_id;
	key_obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;
	strlcpy(key_obj.label, "CIE Authentication Key", sizeof(key_obj.label));

	rv = sc_pkcs15emu_add_rsa_prkey(p15card, &key_obj, &key_info);
	LOG_TEST_RET(p15card->card->ctx, rv, "cannot add CIE private key");
	return SC_SUCCESS;
}

static int
cie_add_puk(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_auth_info puk_info;
	struct sc_pkcs15_object puk_obj;
	int rv;

	memset(&puk_info, 0, sizeof(puk_info));
	memset(&puk_obj, 0, sizeof(puk_obj));
	puk_info.auth_id = cie_puk_id;
	puk_info.attrs.pin.reference = CIE_PUK_REF;
	/* CIE 3.0, Annex A: the PUK can unblock the PIN, but its own
	 * value cannot be changed and its retry counter cannot be reset. */
	puk_info.attrs.pin.flags = SC_PKCS15_PIN_TYPE_FLAGS_PUK_LOCAL |
				   SC_PKCS15_PIN_FLAG_CHANGE_DISABLED |
				   SC_PKCS15_PIN_FLAG_UNBLOCK_DISABLED;
	puk_info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	puk_info.attrs.pin.min_length = 8;
	puk_info.attrs.pin.stored_length = 8;
	puk_info.attrs.pin.max_length = 8;
	puk_info.tries_left = -1;
	puk_info.max_tries = 10;
	sc_format_path("3F00", &puk_info.path);
	strlcpy(puk_obj.label, "CIE PUK", sizeof(puk_obj.label));

	rv = sc_pkcs15emu_add_pin_obj(p15card, &puk_obj, &puk_info);
	LOG_TEST_RET(p15card->card->ctx, rv, "cannot add CIE PUK");
	return SC_SUCCESS;
}

static int
cie_add_pin(sc_pkcs15_card_t *p15card)
{
	struct sc_pkcs15_auth_info pin_info;
	struct sc_pkcs15_object pin_obj;
	int rv;

	memset(&pin_info, 0, sizeof(pin_info));
	memset(&pin_obj, 0, sizeof(pin_obj));
	pin_info.auth_id = cie_auth_id;
	pin_info.attrs.pin.reference = CIE_PIN_REF;
	pin_info.attrs.pin.flags = SC_PKCS15_PIN_TYPE_FLAGS_PIN_LOCAL;
	pin_info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	pin_info.attrs.pin.min_length = 8;
	pin_info.attrs.pin.stored_length = 8;
	pin_info.attrs.pin.max_length = 8;
	pin_info.tries_left = -1;
	pin_info.max_tries = 3;
	sc_format_path("3F00", &pin_info.path);
	pin_obj.flags = SC_PKCS15_CO_FLAG_MODIFIABLE;
	pin_obj.auth_id = cie_puk_id;
	strlcpy(pin_obj.label, "CIE PIN", sizeof(pin_obj.label));

	rv = sc_pkcs15emu_add_pin_obj(p15card, &pin_obj, &pin_info);
	LOG_TEST_RET(p15card->card->ctx, rv, "cannot add CIE PIN");
	return SC_SUCCESS;
}

static void
cie_set_serial(sc_pkcs15_card_t *p15card)
{
	/* Two hex digits per byte and a terminator. The fallback covers
	 * the usual six-byte PAN serial when EF.SN.ICC yields no bytes. */
	char serial[2 * SC_MAX_SERIALNR + 1];

	if (p15card->card->serialnr.len == 0) {
		set_string(&p15card->tokeninfo->serial_number, "000000000000");
		return;
	}
	if (sc_bin_to_hex(p15card->card->serialnr.value,
			    p15card->card->serialnr.len, serial, sizeof(serial),
			    0) < 0)
		return;
	set_string(&p15card->tokeninfo->serial_number, serial);
}

static int
sc_pkcs15emu_cie_init(sc_pkcs15_card_t *p15card)
{
	sc_card_t *card = p15card->card;
	int rv;

	if (card->type != SC_CARD_TYPE_CIE_3_0)
		return SC_ERROR_WRONG_CARD;

	/* Require a fresh login instead of replaying the PIN after SM loss. */
	p15card->opts.use_pin_cache = 0;
	/* Use the certificate on the card when checking the signed objects. */
	p15card->opts.use_file_cache = SC_PKCS15_OPTS_CACHE_NO_FILES;
	set_string(&p15card->tokeninfo->label, "CIE 3.0");
	set_string(&p15card->tokeninfo->manufacturer_id, "IPZS");
	p15card->tokeninfo->flags = SC_PKCS15_TOKEN_READONLY;
	cie_set_serial(p15card);

	rv = cie_add_certificate(p15card);
	LOG_TEST_RET(card->ctx, rv, "cannot add CIE certificate object");
	rv = cie_add_private_key(p15card);
	LOG_TEST_RET(card->ctx, rv, "cannot add CIE private key object");
	rv = cie_add_puk(p15card);
	LOG_TEST_RET(card->ctx, rv, "cannot add CIE PUK object");
	rv = cie_add_pin(p15card);
	LOG_TEST_RET(card->ctx, rv, "cannot add CIE PIN object");

	return SC_SUCCESS;
}

int
sc_pkcs15emu_cie_init_ex(sc_pkcs15_card_t *p15card, struct sc_aid *aid)
{
	(void)aid;
	return sc_pkcs15emu_cie_init(p15card);
}
