/*
 * pkcs15-bit4id.c: PKCS#15 emulation for Bit4id cards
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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bit4id.h"
#include "cards.h"
#include "common/compat_strlcpy.h"
#include "internal.h"
#include "log.h"
#include "pkcs15.h"

#ifdef ENABLE_OPENSSL
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

#define BIT4ID_PATH_NAME     "3F0014001000"
#define BIT4ID_PATH_SERIAL   "3F0010001003"
#define BIT4ID_PATH_P11	     "3F0014009002"
#define BIT4ID_PATH_P11_LIST "3F0014005000"

#define BIT4ID_PIN_ID 0x10
#define BIT4ID_PUK_ID 0x11

static void
bit4id_set_id(sc_pkcs15_id_t *id, const u8 *value, size_t len)
{
	if (len > sizeof(id->value))
		len = sizeof(id->value);
	id->len = len;
	memcpy(id->value, value, len);
}

static void
bit4id_set_label(char *dst, size_t dstlen,
		const u8 *src, size_t srclen)
{
	size_t len = srclen;

	while (len > 0 && (src[len - 1] == '\r' || src[len - 1] == '\n' || src[len - 1] == '\0'))
		len--;
	if (len >= dstlen)
		len = dstlen - 1;
	memcpy(dst, src, len);
	dst[len] = '\0';
}

static int
bit4id_read_path(sc_pkcs15_card_t *p15card, const char *pathstr,
		u8 **data, size_t *len)
{
	sc_path_t path;

	sc_format_path(pathstr, &path);
	return sc_pkcs15_read_file(p15card, &path, data, len, 0);
}

static int
bit4id_read_aid_file(sc_pkcs15_card_t *p15card, u8 type, u8 num,
		u8 **data, size_t *len)
{
	char pathstr[32];

	snprintf(pathstr, sizeof(pathstr), "3F0014009001%02X%02X", type, num);
	return bit4id_read_path(p15card, pathstr, data, len);
}

static int
bit4id_read_cert_der(sc_pkcs15_card_t *p15card, u8 num,
		u8 **der, size_t *derlen)
{
	u8 *raw = NULL;
	size_t rawlen = 0;
	int r;

	r = bit4id_read_aid_file(p15card, 0x20, num, &raw, &rawlen);
	if (r != SC_SUCCESS)
		return r;

	if (bit4id_is_compressed_cert(raw, rawlen)) {
		r = bit4id_decompress_cert(raw, rawlen, der, derlen);
		free(raw);
		return r;
	}

	*der = raw;
	*derlen = rawlen;
	return SC_SUCCESS;
}

static int
bit4id_find_pubkey(sc_pkcs15_card_t *p15card,
		const sc_pkcs15_id_t *id,
		char *label, size_t label_len, size_t *modulus_bits,
		u8 **spki, size_t *spki_len)
{
	struct bit4id_key_container container;
	u8 *raw = NULL;
	size_t rawlen = 0;
	int n, r;

	label[0] = '\0';
	*modulus_bits = 0;

	for (n = 2; n < 0x0f; n++) {
		r = bit4id_read_aid_file(p15card, 0x11, (u8)n, &raw, &rawlen);
		if (r != SC_SUCCESS)
			continue;

		r = bit4id_parse_key_container(raw, rawlen, &container);
		if (r == SC_SUCCESS && container.id_len == id->len && memcmp(container.id, id->value, id->len) == 0) {
			r = bit4id_build_spki(p15card->card->ctx, &container,
					spki, spki_len);
			if (r == SC_SUCCESS) {
				if (container.label_len > 0)
					bit4id_set_label(label, label_len,
							container.label,
							container.label_len);
				if (container.modulus_len > 0)
					*modulus_bits = container.modulus_len * 8;
			}
			free(raw);
			return r;
		}

		free(raw);
		raw = NULL;
	}

	return SC_ERROR_OBJECT_NOT_FOUND;
}

static int
bit4id_find_p11_keyref(sc_pkcs15_card_t *p15card,
		size_t modulus_len, unsigned int *key_ref)
{
	u8 *data = NULL;
	size_t len = 0, off;
	int found = 0;
	int r;

	r = bit4id_read_path(p15card, BIT4ID_PATH_P11_LIST, &data, &len);
	if (r != SC_SUCCESS)
		return r;

	for (off = 0; off + 5 <= len; off += 5) {
		unsigned int usage = data[off];
		unsigned int id = bebytes2ushort(data + off + 1);
		unsigned int bits = bebytes2ushort(data + off + 3);

		if (usage != 0xff || (id & 0xf000) != 0x3000)
			continue;
		if (modulus_len && bits && bits != modulus_len)
			continue;

		*key_ref = id & 0xff;
		found = 1;
		break;
	}

	free(data);
	return found ? SC_SUCCESS : SC_ERROR_OBJECT_NOT_FOUND;
}

static int
bit4id_add_pin(sc_pkcs15_card_t *p15card, const char *label,
		int id, int auth_id, int reference, int flags)
{
	struct sc_pkcs15_auth_info pin_info;
	struct sc_pkcs15_object pin_obj;

	memset(&pin_info, 0, sizeof(pin_info));
	pin_info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
	pin_info.auth_id.len = 1;
	pin_info.auth_id.value[0] = (u8)id;
	pin_info.attrs.pin.reference = reference;
	pin_info.attrs.pin.flags = flags;
	pin_info.attrs.pin.type = SC_PKCS15_PIN_TYPE_ASCII_NUMERIC;
	pin_info.attrs.pin.min_length = 4;
	pin_info.attrs.pin.stored_length = 8;
	pin_info.attrs.pin.max_length = 8;
	pin_info.attrs.pin.pad_char = 0xff;
	pin_info.logged_in = SC_PIN_STATE_UNKNOWN;

	memset(&pin_obj, 0, sizeof(pin_obj));
	strlcpy(pin_obj.label, label, sizeof(pin_obj.label));
	pin_obj.flags = SC_PKCS15_CO_FLAG_PRIVATE |
			(auth_id ? SC_PKCS15_CO_FLAG_MODIFIABLE : 0);
	if (auth_id) {
		pin_obj.auth_id.len = 1;
		pin_obj.auth_id.value[0] = (u8)auth_id;
	}

	return sc_pkcs15emu_add_pin_obj(p15card, &pin_obj, &pin_info);
}

static int
bit4id_add_keyset(sc_pkcs15_card_t *p15card, u8 num)
{
	struct bit4id_metadata meta;
	sc_pkcs15_cert_info_t cert_info;
	sc_pkcs15_pubkey_info_t pubkey_info;
	sc_pkcs15_prkey_info_t prkey_info;
	sc_pkcs15_object_t obj;
	sc_pkcs15_cert_t *cert = NULL;
	u8 *meta_data = NULL, *der = NULL, *spki = NULL;
	size_t meta_len = 0, der_len = 0, spki_len = 0;
	size_t modulus_len = 0, pubkey_bits = 0;
	char pubkey_label[SC_PKCS15_MAX_LABEL_SIZE];
	unsigned int key_ref = 0;
	int pub_usage = 0, pr_usage = 0;
	int ext_info_ok = 0;
#ifdef ENABLE_OPENSSL
	uint32_t ku = 0, xku = 0;
#endif
	int pubkey_found = 0;
	int r;

	r = bit4id_read_aid_file(p15card, 0x21, num, &meta_data, &meta_len);
	if (r != SC_SUCCESS)
		return r;

	r = bit4id_parse_metadata(meta_data, meta_len, &meta);
	if (r != SC_SUCCESS) {
		free(meta_data);
		return r;
	}

	r = bit4id_read_cert_der(p15card, num, &der, &der_len);
	if (r != SC_SUCCESS) {
		free(meta_data);
		return r;
	}

	memset(&cert_info, 0, sizeof(cert_info));
	bit4id_set_id(&cert_info.id, meta.id, meta.id_len);
	cert_info.value.value = der;
	cert_info.value.len = der_len;

	r = sc_pkcs15_read_certificate(p15card, &cert_info, 0, &cert);
	if (r == SC_SUCCESS) {
		if (cert->key && cert->key->algorithm == SC_ALGORITHM_RSA)
			modulus_len = cert->key->u.rsa.modulus.len * 8;
#ifdef ENABLE_OPENSSL
		{
			const u8 *p = cert->data.value;
			X509 *x509 = d2i_X509(NULL, &p, cert->data.len);
			if (x509) {
				uint32_t ex_flags;

				X509_check_purpose(x509, -1, 0);
				ex_flags = X509_get_extension_flags(x509);
				if (ex_flags & EXFLAG_KUSAGE) {
					ext_info_ok = 1;
					ku = X509_get_key_usage(x509);
				}
				if (ex_flags & EXFLAG_XKUSAGE) {
					ext_info_ok = 1;
					xku = X509_get_extended_key_usage(x509);
				}
				X509_free(x509);
			}
		}
#endif
		sc_pkcs15_free_certificate(cert);
		cert = NULL;
	}

	if (ext_info_ok) {
#ifdef ENABLE_OPENSSL
		if (ku & KU_DIGITAL_SIGNATURE) {
			pub_usage |= SC_PKCS15_PRKEY_USAGE_VERIFY;
			pr_usage |= SC_PKCS15_PRKEY_USAGE_SIGN;
		}
		if (ku & KU_NON_REPUDIATION) {
			pub_usage |= SC_PKCS15_PRKEY_USAGE_VERIFY;
			pr_usage |= SC_PKCS15_PRKEY_USAGE_NONREPUDIATION;
		}
		if ((ku & KU_KEY_ENCIPHERMENT) || (ku & KU_KEY_AGREEMENT)) {
			pub_usage |= SC_PKCS15_PRKEY_USAGE_WRAP;
			pr_usage |= SC_PKCS15_PRKEY_USAGE_UNWRAP;
		}
		if ((ku & KU_DATA_ENCIPHERMENT) || (ku & KU_KEY_ENCIPHERMENT) || (xku & XKU_SMIME) || (xku & XKU_SSL_CLIENT)) {
			pub_usage |= SC_PKCS15_PRKEY_USAGE_ENCRYPT;
			pr_usage |= SC_PKCS15_PRKEY_USAGE_DECRYPT;
		}
#endif
	} else {
		pub_usage = SC_PKCS15_PRKEY_USAGE_VERIFY | SC_PKCS15_PRKEY_USAGE_ENCRYPT | SC_PKCS15_PRKEY_USAGE_WRAP;
		pr_usage = SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_DECRYPT | SC_PKCS15_PRKEY_USAGE_UNWRAP;
	}

	r = bit4id_find_pubkey(p15card, &cert_info.id,
			pubkey_label, sizeof(pubkey_label), &pubkey_bits,
			&spki, &spki_len);
	pubkey_found = (r == SC_SUCCESS);

	memset(&obj, 0, sizeof(obj));
	bit4id_set_label(obj.label, sizeof(obj.label), meta.label, meta.label_len);
	cert_info.authority = pubkey_found ? 0 : 1;

	r = sc_pkcs15emu_add_x509_cert(p15card, &obj, &cert_info);
	if (r != SC_SUCCESS) {
		free(meta_data);
		free(der);
		free(spki);
		return r;
	}
	/* the certificate object owns the DER value now */
	der = NULL;

	if (pubkey_found) {
		if (pubkey_bits > 0)
			modulus_len = pubkey_bits;

		memset(&pubkey_info, 0, sizeof(pubkey_info));
		pubkey_info.id = cert_info.id;
		pubkey_info.usage = pub_usage;
		pubkey_info.modulus_length = modulus_len;
		pubkey_info.direct.spki.value = spki;
		pubkey_info.direct.spki.len = spki_len;

		memset(&obj, 0, sizeof(obj));
		if (pubkey_label[0] != '\0')
			strlcpy(obj.label, pubkey_label, sizeof(obj.label));
		else
			bit4id_set_label(obj.label, sizeof(obj.label),
					meta.label, meta.label_len);
		r = sc_pkcs15emu_add_rsa_pubkey(p15card, &obj, &pubkey_info);
		if (r != SC_SUCCESS) {
			free(meta_data);
			free(der);
			free(spki);
			return r;
		}
		/* pubkey_info.direct.spki is owned by the object now */
		spki = NULL;

		memset(&prkey_info, 0, sizeof(prkey_info));
		prkey_info.id = cert_info.id;
		prkey_info.usage = pr_usage;
		prkey_info.modulus_length = modulus_len;
		prkey_info.native = 1;
		if (bit4id_find_p11_keyref(p15card, modulus_len, &key_ref) == SC_SUCCESS) {
			prkey_info.key_reference = (int)key_ref;
			sc_format_path(BIT4ID_PATH_P11, &prkey_info.path);
		} else {
			prkey_info.key_reference = (num == 4) ? 0x10 : 0x02;
		}

		memset(&obj, 0, sizeof(obj));
		bit4id_set_label(obj.label, sizeof(obj.label),
				meta.label, meta.label_len);
		obj.flags = SC_PKCS15_CO_FLAG_PRIVATE;
		obj.auth_id.len = 1;
		obj.auth_id.value[0] = BIT4ID_PIN_ID;
		r = sc_pkcs15emu_add_rsa_prkey(p15card, &obj, &prkey_info);
		if (r != SC_SUCCESS) {
			free(meta_data);
			free(der);
			return r;
		}
	}

	free(meta_data);
	free(der);
	free(spki);
	return SC_SUCCESS;
}

static int
bit4id_init_tokeninfo(sc_pkcs15_card_t *p15card)
{
	u8 *data = NULL;
	size_t len = 0;
	int r;

	set_string(&p15card->tokeninfo->manufacturer_id, "IDEMIA");

	r = bit4id_read_path(p15card, BIT4ID_PATH_SERIAL, &data, &len);
	if (r == SC_SUCCESS && len > 0) {
		char serial[64];
		size_t n = len < sizeof(serial) - 1 ? len : sizeof(serial) - 1;
		memcpy(serial, data, n);
		serial[n] = '\0';
		set_string(&p15card->tokeninfo->serial_number, serial);
	}
	free(data);
	data = NULL;
	len = 0;

	if (p15card->card->name != NULL) {
		set_string(&p15card->tokeninfo->label, p15card->card->name);
	} else {
		r = bit4id_read_path(p15card, BIT4ID_PATH_NAME, &data, &len);
		if (r == SC_SUCCESS && len > 0) {
			char name[128];
			bit4id_set_label(name, sizeof(name), data, len);
			set_string(&p15card->tokeninfo->label, name);
		} else {
			set_string(&p15card->tokeninfo->label, "Bit4id");
		}
		free(data);
	}

	return SC_SUCCESS;
}

int
sc_pkcs15emu_bit4id_init_ex(sc_pkcs15_card_t *p15card,
		struct sc_aid *aid)
{
	int r, n;

	(void)aid;

	if (p15card == NULL || p15card->card == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;

	if (p15card->card->type < SC_CARD_TYPE_BIT4ID_BASE || p15card->card->type >= SC_CARD_TYPE_BIT4ID_BASE + 1000)
		return SC_ERROR_WRONG_CARD;

	SC_FUNC_CALLED(p15card->card->ctx, SC_LOG_DEBUG_NORMAL);

	r = bit4id_init_tokeninfo(p15card);
	LOG_TEST_RET(p15card->card->ctx, r, "Cannot read token info");

	r = bit4id_add_pin(p15card, "Bit4id PIN", BIT4ID_PIN_ID, 0,
			BIT4ID_PIN_ID,
			SC_PKCS15_PIN_FLAG_CASE_SENSITIVE | SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_NEEDS_PADDING);
	LOG_TEST_RET(p15card->card->ctx, r, "Cannot add PIN");

	r = bit4id_add_pin(p15card, "Bit4id PUK", BIT4ID_PUK_ID,
			BIT4ID_PIN_ID, BIT4ID_PUK_ID,
			SC_PKCS15_PIN_FLAG_CASE_SENSITIVE | SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_NEEDS_PADDING | SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN);
	LOG_TEST_RET(p15card->card->ctx, r, "Cannot add PUK");

	for (n = 2; n < 0x0f; n++) {
		r = bit4id_add_keyset(p15card, (u8)n);
		if (r == SC_ERROR_FILE_NOT_FOUND)
			break;
		if (r != SC_SUCCESS) {
			sc_log(p15card->card->ctx,
					"Could not add Bit4id keyset %d: %s",
					n, sc_strerror(r));
			sc_pkcs15_card_clear(p15card);
			return r;
		}
	}

	return SC_SUCCESS;
}
