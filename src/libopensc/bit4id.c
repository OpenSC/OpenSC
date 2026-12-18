/*
 * bit4id.c: helpers for Bit4id smart card file formats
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

#include <stdlib.h>
#include <string.h>

#include "libopensc/bit4id.h"
#include "libopensc/errors.h"
#include "libopensc/internal.h"
#include "libopensc/log.h"
#include "libopensc/pkcs15.h"
#ifdef ENABLE_ZLIB
#include "bit4id-cert-dict.h"
#endif

#define BIT4ID_CERT_MAGIC_1  0x5a82
#define BIT4ID_CERT_MAGIC_2  0x7a82
#define BIT4ID_MAX_CERT_SIZE (64 * 1024)

static int
read_u16(const u8 *data, size_t len, size_t *off, unsigned int *value)
{
	if (*off > len || len - *off < 2)
		return SC_ERROR_INVALID_DATA;
	*value = ((unsigned int)data[*off] << 8) | data[*off + 1];
	*off += 2;
	return SC_SUCCESS;
}

static int
read_bytes(const u8 *data, size_t len, size_t *off, size_t count,
		const u8 **value)
{
	if (*off > len || len - *off < count)
		return SC_ERROR_INVALID_DATA;
	*value = data + *off;
	*off += count;
	return SC_SUCCESS;
}

int
bit4id_parse_key_container(const u8 *data, size_t len,
		struct bit4id_key_container *container)
{
	size_t off = 0;
	unsigned int type, label_len, id_len, modulus_len, exponent_len;
	int r;

	if (data == NULL || container == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;

	memset(container, 0, sizeof(*container));

	if ((r = read_u16(data, len, &off, &type)) != SC_SUCCESS)
		return r;
	if ((r = read_u16(data, len, &off, &label_len)) != SC_SUCCESS)
		return r;
	if ((r = read_bytes(data, len, &off, label_len, &container->label)) != SC_SUCCESS)
		return r;
	container->label_len = label_len;

	if ((r = read_u16(data, len, &off, &id_len)) != SC_SUCCESS)
		return r;
	if ((r = read_bytes(data, len, &off, id_len, &container->id)) != SC_SUCCESS)
		return r;
	container->id_len = id_len;

	/* 18 bytes of reserved data */
	off += 18;
	if (off > len)
		return SC_ERROR_INVALID_DATA;

	if ((r = read_u16(data, len, &off, &modulus_len)) != SC_SUCCESS)
		return r;
	if ((r = read_bytes(data, len, &off, modulus_len, &container->modulus)) != SC_SUCCESS)
		return r;
	container->modulus_len = modulus_len;

	if ((r = read_u16(data, len, &off, &exponent_len)) != SC_SUCCESS)
		return r;
	if ((r = read_bytes(data, len, &off, exponent_len, &container->exponent)) != SC_SUCCESS)
		return r;
	container->exponent_len = exponent_len;

	container->type = type;

	if (container->modulus_len == 0 || container->exponent_len == 0)
		return SC_ERROR_INVALID_DATA;

	return SC_SUCCESS;
}

int
bit4id_parse_metadata(const u8 *data, size_t len,
		struct bit4id_metadata *metadata)
{
	size_t off = 0;
	unsigned int type, label_len, id_len, serial_len;
	int r;

	if (data == NULL || metadata == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;

	memset(metadata, 0, sizeof(*metadata));

	if ((r = read_u16(data, len, &off, &type)) != SC_SUCCESS)
		return r;
	if ((r = read_u16(data, len, &off, &label_len)) != SC_SUCCESS)
		return r;
	if ((r = read_bytes(data, len, &off, label_len, &metadata->label)) != SC_SUCCESS)
		return r;
	metadata->label_len = label_len;

	if ((r = read_u16(data, len, &off, &id_len)) != SC_SUCCESS)
		return r;
	if ((r = read_bytes(data, len, &off, id_len, &metadata->id)) != SC_SUCCESS)
		return r;
	metadata->id_len = id_len;

	/* 4 bytes of reserved data */
	off += 4;
	if (off > len)
		return SC_ERROR_INVALID_DATA;

	if ((r = read_u16(data, len, &off, &serial_len)) != SC_SUCCESS)
		return r;
	if ((r = read_bytes(data, len, &off, serial_len, &metadata->serial)) != SC_SUCCESS)
		return r;
	metadata->serial_len = serial_len;

	metadata->type = type;

	return SC_SUCCESS;
}

#ifdef ENABLE_ZLIB
#include <zlib.h>

static int
inflate_with_dictionary(u8 **out, size_t *outlen,
		const u8 *in, size_t inlen, const u8 *dict, size_t dictlen)
{
	z_stream z;
	u8 *buf = NULL;
	size_t cap;
	int err, r = SC_SUCCESS;

	*out = NULL;
	*outlen = 0;

	if (inlen == 0 || dictlen > 32768)
		return SC_ERROR_INVALID_DATA;

	cap = inlen * 4 + 1024;
	buf = malloc(cap);
	if (buf == NULL)
		return SC_ERROR_OUT_OF_MEMORY;

	memset(&z, 0, sizeof(z));
	err = inflateInit2(&z, -15);
	if (err != Z_OK) {
		free(buf);
		return SC_ERROR_INTERNAL;
	}

	err = inflateSetDictionary(&z, dict, (uInt)dictlen);
	if (err != Z_OK) {
		inflateEnd(&z);
		free(buf);
		return SC_ERROR_INTERNAL;
	}

	z.next_in = (Bytef *)in;
	z.avail_in = (uInt)inlen;

	for (;;) {
		if (z.total_out == cap) {
			size_t new_cap = cap * 2;
			u8 *new_buf;

			if (new_cap > BIT4ID_MAX_CERT_SIZE) {
				if (cap >= BIT4ID_MAX_CERT_SIZE) {
					r = SC_ERROR_BUFFER_TOO_SMALL;
					break;
				}
				new_cap = BIT4ID_MAX_CERT_SIZE;
			}
			new_buf = realloc(buf, new_cap);
			if (new_buf == NULL) {
				r = SC_ERROR_OUT_OF_MEMORY;
				break;
			}
			buf = new_buf;
			cap = new_cap;
		}

		z.next_out = buf + z.total_out;
		z.avail_out = (uInt)(cap - z.total_out);

		err = inflate(&z, Z_FINISH);
		if (err == Z_STREAM_END)
			break;
		if (err == Z_OK)
			continue;
		if (err == Z_BUF_ERROR && z.avail_out == 0)
			continue;

		r = (err == Z_MEM_ERROR) ? SC_ERROR_OUT_OF_MEMORY
					 : SC_ERROR_UNKNOWN_DATA_RECEIVED;
		break;
	}

	if (r == SC_SUCCESS) {
		*out = buf;
		*outlen = z.total_out;
	} else {
		free(buf);
	}

	inflateEnd(&z);
	return r;
}
#endif /* ENABLE_ZLIB */

int
bit4id_is_compressed_cert(const u8 *data, size_t len)
{
	unsigned int magic;

	if (data == NULL || len < 4)
		return 0;

	magic = ((unsigned int)data[0] << 8) | data[1];
	return magic == BIT4ID_CERT_MAGIC_1 || magic == BIT4ID_CERT_MAGIC_2;
}

int
bit4id_decompress_cert(const u8 *data, size_t len, u8 **out, size_t *outlen)
{
#ifdef ENABLE_ZLIB
	const u8 *dict = bit4id_cert_dict;
	size_t dictlen = sizeof(bit4id_cert_dict);
	u8 *rot = NULL;
	unsigned int magic, compressed_len;
	int r;

	if (data == NULL || out == NULL || outlen == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;

	*out = NULL;
	*outlen = 0;

	if (!bit4id_is_compressed_cert(data, len))
		return SC_ERROR_INVALID_DATA;

	magic = ((unsigned int)data[0] << 8) | data[1];

	compressed_len = ((unsigned int)data[2] << 8) | data[3];
	if (len < 4 + compressed_len)
		return SC_ERROR_INVALID_DATA;

	/* 7A82 uses the same dictionary rotated left by 15 bytes. */
	if (magic == BIT4ID_CERT_MAGIC_2) {
		size_t i;

		rot = malloc(dictlen);
		if (rot == NULL)
			return SC_ERROR_OUT_OF_MEMORY;
		for (i = 0; i < dictlen; i++)
			rot[i] = dict[(i + 15) % dictlen];
		dict = rot;
	}

	r = inflate_with_dictionary(out, outlen, data + 4, compressed_len,
			dict, dictlen);
	free(rot);
	return r;
#else
	(void)data;
	(void)len;
	(void)out;
	(void)outlen;
	return SC_ERROR_NOT_SUPPORTED;
#endif
}

int
bit4id_build_spki(struct sc_context *ctx,
		const struct bit4id_key_container *container,
		u8 **out, size_t *outlen)
{
	struct sc_pkcs15_pubkey pubkey;
	int r;

	if (ctx == NULL || container == NULL || out == NULL || outlen == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;

	memset(&pubkey, 0, sizeof(pubkey));
	pubkey.algorithm = SC_ALGORITHM_RSA;
	pubkey.u.rsa.modulus.data = (u8 *)container->modulus;
	pubkey.u.rsa.modulus.len = container->modulus_len;
	pubkey.u.rsa.exponent.data = (u8 *)container->exponent;
	pubkey.u.rsa.exponent.len = container->exponent_len;

	r = sc_pkcs15_encode_pubkey_as_spki(ctx, &pubkey, out, outlen);
	free(pubkey.alg_id);
	return r;
}
