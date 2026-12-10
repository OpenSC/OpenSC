/*
 * bit4id.h: helpers for Bit4id smart card file formats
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

#ifndef _OPENSC_BIT4ID_H
#define _OPENSC_BIT4ID_H

#include "libopensc/opensc.h"
#include "libopensc/types.h"

/*
 * Public key container used by the Bit4id middleware:
 *
 *   u16 type
 *   u16 label_len
 *   u8  label[label_len]
 *   u16 id_len
 *   u8  id[id_len]
 *   u8  reserved[18]
 *   u16 modulus_len
 *   u8  modulus[modulus_len]
 *   u16 exponent_len
 *   u8  exponent[exponent_len]
 */
struct bit4id_key_container {
	unsigned int type;
	const u8 *label;
	size_t label_len;
	const u8 *id;
	size_t id_len;
	const u8 *modulus;
	size_t modulus_len;
	const u8 *exponent;
	size_t exponent_len;
};

/*
 * Certificate/object metadata:
 *
 *   u16 type
 *   u16 label_len
 *   u8  label[label_len]
 *   u16 id_len
 *   u8  id[id_len]
 *   u8  reserved[4]
 *   u16 serial_len
 *   u8  serial[serial_len]
 */
struct bit4id_metadata {
	unsigned int type;
	const u8 *label;
	size_t label_len;
	const u8 *id;
	size_t id_len;
	const u8 *serial;
	size_t serial_len;
};

int bit4id_parse_key_container(const u8 *data, size_t len,
		struct bit4id_key_container *container);
int bit4id_parse_metadata(const u8 *data, size_t len,
		struct bit4id_metadata *metadata);

/*
 * Compressed certificate files start with "5a82" or "7a82", followed by the
 * big-endian length of the raw-deflate payload.  The payload uses the preset
 * dictionary from bit4id-cert-dict.h; "7a82" rotates it left by 15 bytes.
 */
int bit4id_is_compressed_cert(const u8 *data, size_t len);
int bit4id_decompress_cert(const u8 *data, size_t len, u8 **out, size_t *outlen);

/* Encode the parsed container as an X.509 SubjectPublicKeyInfo. */
int bit4id_build_spki(struct sc_context *ctx,
		const struct bit4id_key_container *container,
		u8 **out, size_t *outlen);

#endif /* _OPENSC_BIT4ID_H */
