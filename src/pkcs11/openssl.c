/*
 * OpenSSL helper functions, e.g. for implementing MD5 support
 * et al
 *
 * Copyright (C) 2002 Olaf Kirch <okir@suse.de>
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

#include "config.h"

#ifdef ENABLE_OPENSSL		/* empty file without openssl */
#include <string.h>
#include <limits.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/opensslv.h>
#include <openssl/x509.h>
#include <openssl/conf.h>
#include <openssl/opensslconf.h> /* for OPENSSL_NO_* */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#define OPENSSL_NO_ENGINE
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#endif
#include "libopensc/sc-ossl-compat.h"
#ifndef OPENSSL_NO_EC
#include <openssl/ec.h>
#endif /* OPENSSL_NO_EC */
#ifndef OPENSSL_NO_ENGINE
#include <openssl/engine.h>
#endif /* OPENSSL_NO_ENGINE */
#include <openssl/asn1.h>
#include <openssl/crypto.h>

#include "sc-pkcs11.h"

static CK_RV	sc_pkcs11_openssl_md_init(sc_pkcs11_operation_t *);
static CK_RV	sc_pkcs11_openssl_md_update(sc_pkcs11_operation_t *,
					CK_BYTE_PTR, CK_ULONG);
static CK_RV	sc_pkcs11_openssl_md_final(sc_pkcs11_operation_t *,
					CK_BYTE_PTR, CK_ULONG_PTR);
static void	sc_pkcs11_openssl_md_release(sc_pkcs11_operation_t *);

// clang-format off
static sc_pkcs11_mechanism_type_t openssl_sha1_mech = {
	CKM_SHA_1,
	{ 0, 0, CKF_DIGEST },
	{ -1 },
	sizeof(struct sc_pkcs11_operation),
	sc_pkcs11_openssl_md_release,
	sc_pkcs11_openssl_md_init,
	sc_pkcs11_openssl_md_update,
	sc_pkcs11_openssl_md_final,
	NULL, NULL, NULL, NULL,	/* sign_* */
	NULL, NULL, NULL,	/* verif_* */
	NULL, NULL, NULL,NULL,	/* decrypt_* */
	NULL, NULL, NULL, NULL, /* encrypt */
	NULL,			/* derive */
	NULL,			/* wrap */
	NULL,			/* unwrap */
	NULL,			/* decapsulate */
	NULL,			/* mech_data */
	NULL,			/* free_mech_data */
	NULL,			/* copy_mech_data */
};

static sc_pkcs11_mechanism_type_t openssl_sha224_mech = {
	CKM_SHA224,
	{ 0, 0, CKF_DIGEST },
	{ -1 },
	sizeof(struct sc_pkcs11_operation),
	sc_pkcs11_openssl_md_release,
	sc_pkcs11_openssl_md_init,
	sc_pkcs11_openssl_md_update,
	sc_pkcs11_openssl_md_final,
	NULL, NULL, NULL, NULL,	/* sign_* */
	NULL, NULL, NULL,	/* verif_* */
	NULL, NULL, NULL, NULL,	/* decrypt_* */
	NULL, NULL, NULL, NULL, /* encrypt */
	NULL,			/* derive */
	NULL,			/* wrap */
	NULL,			/* unwrap */
	NULL,			/* decapsulate */
	NULL,			/* mech_data */
	NULL,			/* free_mech_data */
	NULL,			/* copy_mech_data */
};

static sc_pkcs11_mechanism_type_t openssl_sha256_mech = {
	CKM_SHA256,
	{ 0, 0, CKF_DIGEST },
	{ -1 },
	sizeof(struct sc_pkcs11_operation),
	sc_pkcs11_openssl_md_release,
	sc_pkcs11_openssl_md_init,
	sc_pkcs11_openssl_md_update,
	sc_pkcs11_openssl_md_final,
	NULL, NULL, NULL, NULL,	/* sign_* */
	NULL, NULL, NULL,	/* verif_* */
	NULL, NULL, NULL, NULL,	/* decrypt_* */
	NULL, NULL, NULL, NULL, /* encrypt */
	NULL,			/* derive */
	NULL,			/* wrap */
	NULL,			/* unwrap */
	NULL,			/* decapsulate */
	NULL,			/* mech_data */
	NULL,			/* free_mech_data */
	NULL,			/* copy_mech_data */
};

static sc_pkcs11_mechanism_type_t openssl_sha384_mech = {
	CKM_SHA384,
	{ 0, 0, CKF_DIGEST },
	{ -1 },
	sizeof(struct sc_pkcs11_operation),
	sc_pkcs11_openssl_md_release,
	sc_pkcs11_openssl_md_init,
	sc_pkcs11_openssl_md_update,
	sc_pkcs11_openssl_md_final,
	NULL, NULL, NULL, NULL,	/* sign_* */
	NULL, NULL, NULL,	/* verif_* */
	NULL, NULL, NULL, NULL,	/* decrypt_* */
	NULL, NULL, NULL, NULL, /* encrypt */
	NULL,			/* derive */
	NULL,			/* wrap */
	NULL,			/* unwrap */
	NULL,			/* decapsulate */
	NULL,			/* mech_data */
	NULL,			/* free_mech_data */
	NULL,			/* copy_mech_data */
};

static sc_pkcs11_mechanism_type_t openssl_sha512_mech = {
	CKM_SHA512,
	{ 0, 0, CKF_DIGEST },
	{ -1 },
	sizeof(struct sc_pkcs11_operation),
	sc_pkcs11_openssl_md_release,
	sc_pkcs11_openssl_md_init,
	sc_pkcs11_openssl_md_update,
	sc_pkcs11_openssl_md_final,
	NULL, NULL, NULL, NULL,	/* sign_* */
	NULL, NULL, NULL,	/* verif_* */
	NULL, NULL, NULL, NULL,	/* decrypt_* */
	NULL, NULL, NULL, NULL, /* encrypt */
	NULL,			/* derive */
	NULL,			/* wrap */
	NULL,			/* unwrap */
	NULL,			/* decapsulate */
	NULL,			/* mech_data */
	NULL,			/* free_mech_data */
	NULL,			/* copy_mech_data */
};

static sc_pkcs11_mechanism_type_t openssl_gostr3411_mech = {
	CKM_GOSTR3411,
	{ 0, 0, CKF_DIGEST },
	{ -1 },
	sizeof(struct sc_pkcs11_operation),
	sc_pkcs11_openssl_md_release,
	sc_pkcs11_openssl_md_init,
	sc_pkcs11_openssl_md_update,
	sc_pkcs11_openssl_md_final,
	NULL, NULL, NULL, NULL,	/* sign_* */
	NULL, NULL, NULL,	/* verif_* */
	NULL, NULL, NULL,NULL,	/* decrypt_* */
	NULL, NULL, NULL, NULL, /* encrypt */
	NULL,			/* derive */
	NULL,			/* wrap */
	NULL,			/* unwrap */
	NULL,			/* decapsulate */
	NULL,			/* mech_data */
	NULL,			/* free_mech_data */
	NULL,			/* copy_mech_data */
};

static sc_pkcs11_mechanism_type_t openssl_md5_mech = {
	CKM_MD5,
	{ 0, 0, CKF_DIGEST },
	{ -1 },
	sizeof(struct sc_pkcs11_operation),
	sc_pkcs11_openssl_md_release,
	sc_pkcs11_openssl_md_init,
	sc_pkcs11_openssl_md_update,
	sc_pkcs11_openssl_md_final,
	NULL, NULL, NULL, NULL,	/* sign_* */
	NULL, NULL, NULL,	/* verif_* */
	NULL, NULL, NULL, NULL,	/* decrypt_* */
	NULL, NULL, NULL, NULL, /* encrypt */
	NULL,			/* derive */
	NULL,			/* wrap */
	NULL,			/* unwrap */
	NULL,			/* decapsulate */
	NULL,			/* mech_data */
	NULL,			/* free_mech_data */
	NULL,			/* copy_mech_data */
};

static sc_pkcs11_mechanism_type_t openssl_ripemd160_mech = {
	CKM_RIPEMD160,
	{ 0, 0, CKF_DIGEST },
	{ -1 },
	sizeof(struct sc_pkcs11_operation),
	sc_pkcs11_openssl_md_release,
	sc_pkcs11_openssl_md_init,
	sc_pkcs11_openssl_md_update,
	sc_pkcs11_openssl_md_final,
	NULL, NULL, NULL, NULL,	/* sign_* */
	NULL, NULL, NULL,	/* verif_* */
	NULL, NULL, NULL, NULL,	/* decrypt_* */
	NULL, NULL, NULL, NULL, /* encrypt */
	NULL,			/* derive */
	NULL,			/* wrap */
	NULL,			/* unwrap */
	NULL,			/* decapsulate */
	NULL,			/* mech_data */
	NULL,			/* free_mech_data */
	NULL,			/* copy_mech_data */
};
// clang-format on

static void *
dup_mem(const void *in, size_t in_len)
{
	void *out;

	if (!in || in_len == 0)
		return NULL;
	out = malloc(in_len);
	if (out)
		memcpy(out, in, in_len);
	return out;
}

static CK_RV ossl_md_copy(const void *src, void **dst)
{
	if (!dst)
		return CKR_ARGUMENTS_BAD;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	if (src) {
		int ret = EVP_MD_up_ref((EVP_MD *)src);
		if (ret != 1) {
			return CKR_GENERAL_ERROR;
		}
	}
#endif
	*dst = (EVP_MD *)src;
	return CKR_OK;
}

static void ossl_md_free(const void *md)
{
	if (md)
		sc_evp_md_free((EVP_MD *)md);
}

void
sc_pkcs11_register_openssl_mechanisms(struct sc_pkcs11_card *p11card)
{
	sc_pkcs11_mechanism_type_t *mt = NULL;
/*
 * Engine support is being deprecated in 3.0. OpenSC loads GOST as engine.
 * When GOST developers convert to provider, we can load the provider
 */
#if !defined(OPENSSL_NO_ENGINE)
	ENGINE *e = ENGINE_by_id("gost");
	if (!e)
	{
#if defined(OPENSSL_NO_STATIC_ENGINE) || defined(OPENSSL_NO_GOST) || defined(LIBRESSL_VERSION_NUMBER)
		/* try to load dynamic gost engine */
		e = ENGINE_by_id("dynamic");
		if (!e) {
			ENGINE_load_dynamic();
			e = ENGINE_by_id("dynamic");
		}
		if (e && (!ENGINE_ctrl_cmd_string(e, "SO_PATH", "gost", 0) ||
					!ENGINE_ctrl_cmd_string(e, "LOAD", NULL, 0))) {
			ENGINE_free(e);
			e = NULL;
		}
#endif /* OPENSSL_NO_STATIC_ENGINE || OPENSSL_NO_GOST || LIBRESSL_VERSION_NUMBER */
	}
	if (e) {
		ENGINE_set_default(e, ENGINE_METHOD_ALL);
		ENGINE_free(e);
	}

#endif /* !defined(OPENSSL_NO_ENGINE) */

	openssl_sha1_mech.mech_data = sc_evp_md(context, "sha1");
	openssl_sha1_mech.free_mech_data = ossl_md_free;
	openssl_sha1_mech.copy_mech_data = ossl_md_copy;
	mt = dup_mem(&openssl_sha1_mech, sizeof openssl_sha1_mech);
	sc_pkcs11_register_mechanism(p11card, mt, NULL);
	sc_pkcs11_free_mechanism(&mt);

	openssl_sha224_mech.mech_data = sc_evp_md(context, "sha224");
	openssl_sha224_mech.free_mech_data = ossl_md_free;
	openssl_sha224_mech.copy_mech_data = ossl_md_copy;
	mt = dup_mem(&openssl_sha224_mech, sizeof openssl_sha224_mech);
	sc_pkcs11_register_mechanism(p11card, mt, NULL);
	sc_pkcs11_free_mechanism(&mt);

	openssl_sha256_mech.mech_data = sc_evp_md(context, "sha256");
	openssl_sha256_mech.free_mech_data = ossl_md_free;
	openssl_sha256_mech.copy_mech_data = ossl_md_copy;
	mt = dup_mem(&openssl_sha256_mech, sizeof openssl_sha256_mech);
	sc_pkcs11_register_mechanism(p11card, mt, NULL);
	sc_pkcs11_free_mechanism(&mt);

	openssl_sha384_mech.mech_data = sc_evp_md(context, "sha384");
	openssl_sha384_mech.free_mech_data = ossl_md_free;
	openssl_sha384_mech.copy_mech_data = ossl_md_copy;
	mt = dup_mem(&openssl_sha384_mech, sizeof openssl_sha384_mech);
	sc_pkcs11_register_mechanism(p11card, mt, NULL);
	sc_pkcs11_free_mechanism(&mt);

	openssl_sha512_mech.mech_data = sc_evp_md(context, "sha512");
	openssl_sha512_mech.free_mech_data = ossl_md_free;
	openssl_sha512_mech.copy_mech_data = ossl_md_copy;
	mt = dup_mem(&openssl_sha512_mech, sizeof openssl_sha512_mech);
	sc_pkcs11_register_mechanism(p11card, mt, NULL);
	sc_pkcs11_free_mechanism(&mt);

	if (!FIPS_mode()) {
		openssl_md5_mech.mech_data = sc_evp_md(context, "md5");
		openssl_md5_mech.free_mech_data = ossl_md_free;
		openssl_md5_mech.copy_mech_data = ossl_md_copy;
		mt = dup_mem(&openssl_md5_mech, sizeof openssl_md5_mech);
		sc_pkcs11_register_mechanism(p11card, mt, NULL);
		sc_pkcs11_free_mechanism(&mt);

		openssl_ripemd160_mech.mech_data = sc_evp_md(context, "ripemd160");
		openssl_ripemd160_mech.free_mech_data = ossl_md_free;
		openssl_ripemd160_mech.copy_mech_data = ossl_md_copy;
		mt = dup_mem(&openssl_ripemd160_mech, sizeof openssl_ripemd160_mech);
		sc_pkcs11_register_mechanism(p11card, mt, NULL);
		sc_pkcs11_free_mechanism(&mt);

	}
	openssl_gostr3411_mech.mech_data = EVP_get_digestbynid(NID_id_GostR3411_94);
	mt = dup_mem(&openssl_gostr3411_mech, sizeof openssl_gostr3411_mech);
	sc_pkcs11_register_mechanism(p11card, mt, NULL);
	sc_pkcs11_free_mechanism(&mt);

}


/*
 * Handle OpenSSL digest functions
 */
#define DIGEST_CTX(op) \
	(op ? (EVP_MD_CTX *) (op)->priv_data : NULL)

static CK_RV sc_pkcs11_openssl_md_init(sc_pkcs11_operation_t *op)
{
	sc_pkcs11_mechanism_type_t *mt;
	EVP_MD_CTX	*md_ctx;
	EVP_MD		*md;

	if (!op || !(mt = op->type) || !(md = (EVP_MD *) mt->mech_data))
		return CKR_ARGUMENTS_BAD;

	if (op->priv_data) {
		EVP_MD_CTX_destroy((EVP_MD_CTX *)op->priv_data);
		op->priv_data = NULL;
	}

	if (!(md_ctx = EVP_MD_CTX_create())) {
		sc_log_openssl(context);
		return CKR_HOST_MEMORY;
	}
	if (!EVP_DigestInit(md_ctx, md)) {
		sc_log_openssl(context);
		EVP_MD_CTX_destroy(md_ctx);
		return CKR_GENERAL_ERROR;
	}
	op->priv_data = md_ctx;
	return CKR_OK;
}

static CK_RV sc_pkcs11_openssl_md_update(sc_pkcs11_operation_t *op,
				CK_BYTE_PTR pData, CK_ULONG pDataLen)
{
	EVP_MD_CTX *md_ctx = DIGEST_CTX(op);
	if (!md_ctx) {
		sc_log_openssl(context);
		return CKR_ARGUMENTS_BAD;
	}
	if (!pData && pDataLen > 0)
		return CKR_ARGUMENTS_BAD;
	if (pDataLen == 0)
		return CKR_OK;
	if (!EVP_DigestUpdate(md_ctx, pData, pDataLen)) {
		sc_log_openssl(context);
		return CKR_GENERAL_ERROR;
	}
	return CKR_OK;
}

static CK_RV sc_pkcs11_openssl_md_final(sc_pkcs11_operation_t *op,
				CK_BYTE_PTR pDigest, CK_ULONG_PTR pulDigestLen)
{
	unsigned int tmp_len = 0;
	int md_size;
	EVP_MD_CTX *md_ctx = DIGEST_CTX(op);

	if (!md_ctx || !pulDigestLen)
		return CKR_ARGUMENTS_BAD;

	md_size = EVP_MD_CTX_size(md_ctx);
	if (md_size <= 0)
		return CKR_GENERAL_ERROR;

	if (pDigest == NULL) {
		*pulDigestLen = (CK_ULONG)md_size;
		return CKR_OK;
	}

	if (*pulDigestLen < (CK_ULONG)md_size) {
		sc_log(context, "Provided buffer too small: %lu < %d",
				*pulDigestLen, md_size);
		*pulDigestLen = (CK_ULONG)md_size;
		return CKR_BUFFER_TOO_SMALL;
	}
	if (!EVP_DigestFinal(md_ctx, pDigest, &tmp_len)) {
		sc_log_openssl(context);
		return CKR_GENERAL_ERROR;
	}
	*pulDigestLen = (CK_ULONG)tmp_len;
	return CKR_OK;
}

static void sc_pkcs11_openssl_md_release(sc_pkcs11_operation_t *op)
{
	if (op) {
		EVP_MD_CTX	*md_ctx = DIGEST_CTX(op);
		if (md_ctx)
			EVP_MD_CTX_destroy(md_ctx);
		op->priv_data = NULL;
	}
}

#if !defined(OPENSSL_NO_EC)

static unsigned char *
reverse(const unsigned char *buf, size_t len)
{
	unsigned char *out;
	unsigned char tmp;
	size_t i;

	if (buf == NULL || len == 0)
		return NULL;

	out = malloc(len);
	if (out == NULL)
		return NULL;

	memcpy(out, buf, len);
	for (i = 0; i < len / 2; ++i) {
		tmp = out[i];
		out[i] = out[len - 1 - i];
		out[len - 1 - i] = tmp;
	}
	return out;
}

static CK_RV gostr3410_verify_data(const CK_BYTE_PTR pubkey, CK_ULONG pubkey_len,
		const CK_BYTE_PTR params, CK_ULONG params_len,
		CK_BYTE_PTR data, CK_ULONG data_len,
		CK_BYTE_PTR signat, CK_ULONG signat_len)
{
	EVP_PKEY *pkey;
	EVP_PKEY_CTX *pkey_ctx = NULL;
	EC_POINT *P;
	BIGNUM *X, *Y;
	ASN1_OCTET_STRING *octet = NULL;
	char paramset[2] = "A";
	int r = -1, ret_vrf = 0;
#if OPENSSL_VERSION_NUMBER < 0x30000000L
	const EC_GROUP *group = NULL;
#else
	EC_GROUP *group = NULL;
	char group_name[256];
	OSSL_PARAM *old_params = NULL, *new_params = NULL, *p = NULL;
	OSSL_PARAM_BLD *bld = NULL;
	unsigned char *buf = NULL;
	size_t buf_len = 0;
	EVP_PKEY *new_pkey = NULL;
#endif

	pkey = EVP_PKEY_new();
	if (!pkey) {
		sc_log_openssl(context);
		return CKR_HOST_MEMORY;
	}

	r = EVP_PKEY_set_type(pkey, NID_id_GostR3410_2001);
	if (r == 1) {
		pkey_ctx = EVP_PKEY_CTX_new(pkey, NULL);
		if (!pkey_ctx) {
			sc_log_openssl(context);
			EVP_PKEY_free(pkey);
			return CKR_HOST_MEMORY;
		}
		/* FIXME: fully check params[] */
		if (params && params_len > 0 && params[params_len - 1] >= 1 &&
				params[params_len - 1] <= 3) {
			paramset[0] += params[params_len - 1] - 1;
			r = EVP_PKEY_CTX_ctrl_str(pkey_ctx, "paramset", paramset);
		} else
			r = -1;
		if (r == 1)
			r = EVP_PKEY_paramgen_init(pkey_ctx);
		if (r == 1)
			r = EVP_PKEY_paramgen(pkey_ctx, &pkey);
#if OPENSSL_VERSION_NUMBER < 0x30000000L
		if (r == 1 && EVP_PKEY_get0(pkey) != NULL)
			group = EC_KEY_get0_group(EVP_PKEY_get0(pkey));
#else
		if (r == 1) {
			EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, group_name, sizeof(group_name), NULL);
			group = EC_GROUP_new_by_curve_name(OBJ_txt2nid(group_name));
		}
#endif
		r = -1;
		if (group && pubkey && pubkey_len > 0 && pubkey_len <= LONG_MAX) {
			const unsigned char *p = pubkey;
			octet = d2i_ASN1_OCTET_STRING(NULL, &p, (long)pubkey_len);
		}
		if (group && octet && ASN1_STRING_get0_data(octet) && ASN1_STRING_length(octet) >= 2) {
			X = BN_lebin2bn(ASN1_STRING_get0_data(octet), ASN1_STRING_length(octet) / 2, NULL);
			Y = BN_lebin2bn(ASN1_STRING_get0_data(octet) + ASN1_STRING_length(octet) / 2, ASN1_STRING_length(octet) / 2, NULL);
			ASN1_OCTET_STRING_free(octet);
			octet = NULL;
			P = EC_POINT_new(group);
			if (P && X && Y)
				r = EC_POINT_set_affine_coordinates(group, P, X, Y, NULL);
			BN_free(X);
			BN_free(Y);

#if OPENSSL_VERSION_NUMBER < 0x30000000L
			if (r == 1 && EVP_PKEY_get0(pkey) && P)
				r = EC_KEY_set_public_key(EVP_PKEY_get0(pkey), P);
#else
			if (r == 1 && P) {
				buf_len = EC_POINT_point2oct(group, P, POINT_CONVERSION_COMPRESSED, NULL, 0, NULL);
				if (!(buf = malloc(buf_len)))
					r = -1;
				if (r == 1) {
					size_t len = EC_POINT_point2oct(group, P, POINT_CONVERSION_COMPRESSED, buf,
							buf_len, NULL);
					if (len == 0) {
						sc_log_openssl(context);
						r = -1;
					}
				}

				if (r != 1 ||
						EVP_PKEY_todata(pkey, EVP_PKEY_KEYPAIR, &old_params) != 1 ||
						!(bld = OSSL_PARAM_BLD_new()) ||
						OSSL_PARAM_BLD_push_octet_string(bld, "pub", buf, buf_len) != 1 ||
						!(new_params = OSSL_PARAM_BLD_to_param(bld)) ||
						!(p = OSSL_PARAM_merge(old_params, new_params))) {
					sc_log_openssl(context);
					r = -1;
				}
				free(buf);
				OSSL_PARAM_BLD_free(bld);

				if (r == 1) {
					if (EVP_PKEY_fromdata_init(pkey_ctx) != 1 ||
							EVP_PKEY_fromdata(pkey_ctx, &new_pkey, EVP_PKEY_KEYPAIR, p) != 1) {
						sc_log_openssl(context);
						r = -1;
					}
				}
				OSSL_PARAM_free(old_params);
				OSSL_PARAM_free(new_params);
				OSSL_PARAM_free(p);

				if (r == 1) {
					EVP_PKEY_free(pkey);
					pkey = new_pkey;
				}
			}
#endif
			EC_POINT_free(P);
		}
		if (octet) {
			ASN1_OCTET_STRING_free(octet);
			octet = NULL;
		}
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
		if (group)
			EC_GROUP_free(group);
#endif
		if (r == 1) {
			unsigned char *rev_data = reverse(data, data_len);
			if (rev_data == NULL) {
				r = -1;
			} else {
				r = EVP_PKEY_verify_init(pkey_ctx);
				if (r == 1)
					ret_vrf = EVP_PKEY_verify(pkey_ctx, signat, signat_len,
							rev_data, data_len);
				free(rev_data);
			}
		}
	}
	EVP_PKEY_CTX_free(pkey_ctx);
	EVP_PKEY_free(pkey);
	if (r != 1) {
		return CKR_GENERAL_ERROR;
	}
	return ret_vrf == 1 ? CKR_OK : CKR_SIGNATURE_INVALID;
}
#endif /* !defined(OPENSSL_NO_EC) */

/* Digest for a PKCS#11 hash mechanism, used by RSA-PSS and RSA-OAEP */
static EVP_MD *
hash_mech_md(CK_MECHANISM_TYPE hash)
{
	switch (hash) {
	case CKM_SHA_1:
		return sc_evp_md(context, "sha1");
	case CKM_SHA224:
		return sc_evp_md(context, "sha224");
	case CKM_SHA256:
		return sc_evp_md(context, "sha256");
	case CKM_SHA384:
		return sc_evp_md(context, "sha384");
	case CKM_SHA512:
		return sc_evp_md(context, "sha512");
	default:
		return NULL;
	}
}

/* Digest for a PKCS#11 MGF1 type, used by RSA-PSS and RSA-OAEP */
static EVP_MD *
mgf1_md(CK_RSA_PKCS_MGF_TYPE mgf)
{
	switch (mgf) {
	case CKG_MGF1_SHA1:
		return sc_evp_md(context, "sha1");
	case CKG_MGF1_SHA224:
		return sc_evp_md(context, "sha224");
	case CKG_MGF1_SHA256:
		return sc_evp_md(context, "sha256");
	case CKG_MGF1_SHA384:
		return sc_evp_md(context, "sha384");
	case CKG_MGF1_SHA512:
		return sc_evp_md(context, "sha512");
	default:
		return NULL;
	}
}

static CK_RV
verify_evp_md(EVP_PKEY *pkey, int expected_key_type,
		sc_pkcs11_operation_t *md,
		CK_BYTE_PTR signat, CK_ULONG signat_len)
{
	int res = -1;
	EVP_MD_CTX *md_ctx = DIGEST_CTX(md);

	/* This does not really use the data argument, but the data
	 * are already collected in the md_ctx
	 */
	sc_log(context, "Trying to verify using EVP");
	if (EVP_PKEY_base_id(pkey) != expected_key_type) {
		sc_log(context, "Unexpected key type %d (expected %d)",
				EVP_PKEY_base_id(pkey), expected_key_type);
		return CKR_KEY_TYPE_INCONSISTENT;
	}
	if (md_ctx == NULL) {
		sc_log(context, "Missing digest context");
		return CKR_GENERAL_ERROR;
	}

	if (expected_key_type == EVP_PKEY_EC) {
		unsigned char *signat_tmp = NULL;
		size_t signat_len_tmp = 0;
		int r;

		r = sc_asn1_sig_value_rs_to_sequence(context, signat,
				signat_len, &signat_tmp, &signat_len_tmp);
		if (r == 0 && signat_len_tmp <= UINT_MAX) {
			res = sc_evp_verify_final(context, md_ctx, signat_tmp, (unsigned int)signat_len_tmp, pkey);
		} else {
			sc_log(context, "sc_asn1_sig_value_rs_to_sequence failed r:%d "
					"or output too long signat_len_tmp:%zu",
					r, signat_len_tmp);
		}
		free(signat_tmp);
	} else {
		if (signat_len <= UINT_MAX)
			res = sc_evp_verify_final(context, md_ctx, signat, (unsigned int)signat_len, pkey);
	}

	if (res == 1) {
		return CKR_OK;
	} else if (res == 0) {
		sc_log_openssl(context);
		sc_log(context, "EVP_VerifyFinal(): Signature invalid");
		return CKR_SIGNATURE_INVALID;
	} else {
		sc_log_openssl(context);
		sc_log(context, "EVP_VerifyFinal() returned %d", res);
		return CKR_GENERAL_ERROR;
	}
}

/* If plain CKM_ECDSA (without any hashing) is used or card supports
 * on-card CKM_ECDSA_SHAx only we land here. Since for CKM_ECDSA_SHAx no
 * hashing happened in C_VerifyUpdate() we do it here instead.
 */
static CK_RV
verify_ecdsa(EVP_PKEY *pkey, CK_MECHANISM_PTR mech,
		CK_BYTE_PTR data, CK_ULONG data_len,
		CK_BYTE_PTR signat, CK_ULONG signat_len)
{
	int res = -1;
	size_t signat_len_tmp = 0;
	unsigned char *signat_tmp = NULL;
	unsigned char digest[EVP_MAX_MD_SIZE];
	EVP_PKEY_CTX *ctx = NULL;
	int r;

	sc_log(context, "Trying to verify using EVP");

	if (EVP_PKEY_base_id(pkey) != EVP_PKEY_EC) {
		sc_log(context, "Unexpected key type %d for ECDSA", EVP_PKEY_base_id(pkey));
		return CKR_KEY_TYPE_INCONSISTENT;
	}

	/* If needed, hash input first */
	if (mech->mechanism != CKM_ECDSA) {
		EVP_MD_CTX *mdctx;
		EVP_MD *md2 = NULL;
		unsigned int digest_len = 0;

		switch (mech->mechanism) {
		case CKM_ECDSA_SHA1:
			md2 = sc_evp_md(context, "sha1");
			break;
		case CKM_ECDSA_SHA224:
			md2 = sc_evp_md(context, "sha224");
			break;
		case CKM_ECDSA_SHA256:
			md2 = sc_evp_md(context, "sha256");
			break;
		case CKM_ECDSA_SHA384:
			md2 = sc_evp_md(context, "sha384");
			break;
		case CKM_ECDSA_SHA512:
			md2 = sc_evp_md(context, "sha512");
			break;
		default:
			return CKR_GENERAL_ERROR;
		}
		if (md2 == NULL) {
			sc_log_openssl(context);
			return CKR_GENERAL_ERROR;
		}
		if ((mdctx = EVP_MD_CTX_new()) == NULL) {
			sc_log_openssl(context);
			sc_evp_md_free(md2);
			return CKR_HOST_MEMORY;
		}
		if (!EVP_DigestInit(mdctx, md2) ||
				!EVP_DigestUpdate(mdctx, data, data_len) ||
				!EVP_DigestFinal(mdctx, digest, &digest_len)) {
			sc_log_openssl(context);
			EVP_MD_CTX_free(mdctx);
			sc_evp_md_free(md2);
			return CKR_GENERAL_ERROR;
		}
		EVP_MD_CTX_free(mdctx);
		sc_evp_md_free(md2);
		data = digest;
		data_len = digest_len;
	}

	ctx = sc_evp_pkey_ctx_new(context, pkey);
	if (ctx == NULL) {
		sc_log_openssl(context);
		return CKR_HOST_MEMORY;
	}

	r = sc_asn1_sig_value_rs_to_sequence(context, signat, signat_len,
			&signat_tmp, &signat_len_tmp);
	if (r == 0 && EVP_PKEY_verify_init(ctx) == 1) {
		res = EVP_PKEY_verify(ctx, signat_tmp, signat_len_tmp, data, data_len);
	} else if (r != 0) {
		sc_log(context, "sc_asn1_sig_value_rs_to_sequence failed r:%d", r);
	}
	free(signat_tmp);
	EVP_PKEY_CTX_free(ctx);

	if (res == 1) {
		return CKR_OK;
	} else if (res == 0) {
		sc_log_openssl(context);
		return CKR_SIGNATURE_INVALID;
	} else {
		sc_log_openssl(context);
		return CKR_GENERAL_ERROR;
	}
}

static CK_RV
verify_digest_verify(EVP_PKEY *pkey, CK_MECHANISM_PTR mech,
		CK_BYTE_PTR data, CK_ULONG data_len,
		CK_BYTE_PTR signat, CK_ULONG signat_len)
{
#if defined(EVP_PKEY_ED25519) || defined(EVP_PKEY_ED448) || \
    defined(EVP_PKEY_ML_DSA_44) || defined(EVP_PKEY_SLH_DSA_SHA2_128S)
	EVP_MD_CTX *md_ctx = NULL;
	EVP_PKEY_CTX *pctx = NULL;
	int pkey_size, r, res = -1, nid;
	const unsigned char *ctx_str = NULL;
	size_t ctx_len = 0;

	sc_log(context, "Trying to verify using EVP DigestVerify");

	nid = EVP_PKEY_base_id(pkey);
	switch (mech->mechanism) {
	case CKM_EDDSA:
		switch (nid) {
#ifdef EVP_PKEY_ED25519
		case EVP_PKEY_ED25519:
			break;
#endif
#ifdef EVP_PKEY_ED448
		case EVP_PKEY_ED448:
			break;
#endif
		default:
			sc_log(context, "Unexpected or unsupported key type %d for CKM_EDDSA", nid);
			return CKR_GENERAL_ERROR;
		}
		if (mech->pParameter && mech->ulParameterLen == sizeof(CK_EDDSA_PARAMS)) {
			CK_EDDSA_PARAMS *ed_params = (CK_EDDSA_PARAMS *)mech->pParameter;
			ctx_str = ed_params->pContextData;
			ctx_len = ed_params->ulContextDataLen;
		}
		break;

#ifdef EVP_PKEY_ML_DSA_44
	case CKM_ML_DSA:
		switch (nid) {
		case EVP_PKEY_ML_DSA_44:
		case EVP_PKEY_ML_DSA_65:
		case EVP_PKEY_ML_DSA_87:
			break;
		default:
			sc_log(context, "Unexpected or unsupported key type %d for CKM_ML_DSA", nid);
			return CKR_GENERAL_ERROR;
		}
		if (mech->pParameter && mech->ulParameterLen == sizeof(CK_SIGN_ADDITIONAL_CONTEXT)) {
			CK_SIGN_ADDITIONAL_CONTEXT *actx = (CK_SIGN_ADDITIONAL_CONTEXT *)mech->pParameter;
			ctx_str = actx->pContext;
			ctx_len = actx->ulContextLen;
		}
		break;
#endif

#ifdef EVP_PKEY_SLH_DSA_SHA2_128S
	case CKM_SLH_DSA:
		switch (nid) {
		case EVP_PKEY_SLH_DSA_SHA2_128S:
		case EVP_PKEY_SLH_DSA_SHAKE_128S:
		case EVP_PKEY_SLH_DSA_SHA2_128F:
		case EVP_PKEY_SLH_DSA_SHAKE_128F:
		case EVP_PKEY_SLH_DSA_SHA2_192S:
		case EVP_PKEY_SLH_DSA_SHAKE_192S:
		case EVP_PKEY_SLH_DSA_SHA2_192F:
		case EVP_PKEY_SLH_DSA_SHAKE_192F:
		case EVP_PKEY_SLH_DSA_SHA2_256S:
		case EVP_PKEY_SLH_DSA_SHAKE_256S:
		case EVP_PKEY_SLH_DSA_SHA2_256F:
		case EVP_PKEY_SLH_DSA_SHAKE_256F:
			break;
		default:
			sc_log(context, "Unexpected or unsupported key type %d for CKM_SLH_DSA", nid);
			return CKR_GENERAL_ERROR;
		}
		if (mech->pParameter && mech->ulParameterLen == sizeof(CK_SIGN_ADDITIONAL_CONTEXT)) {
			CK_SIGN_ADDITIONAL_CONTEXT *actx = (CK_SIGN_ADDITIONAL_CONTEXT *)mech->pParameter;
			ctx_str = actx->pContext;
			ctx_len = actx->ulContextLen;
		}
		break;
#endif

	default:
		return CKR_MECHANISM_INVALID;
	}

	pkey_size = EVP_PKEY_size(pkey);
	if (pkey_size <= 0) {
		sc_log_openssl(context);
		return CKR_GENERAL_ERROR;
	}
	if (signat_len != (CK_ULONG)pkey_size)
		return CKR_SIGNATURE_INVALID;

	md_ctx = EVP_MD_CTX_new();
	if (md_ctx == NULL) {
		sc_log_openssl(context);
		return CKR_HOST_MEMORY;
	}

	r = sc_evp_digest_verify_init(context, md_ctx, &pctx, NULL, pkey);
	if (r == 1) {
		if (ctx_str != NULL && ctx_len > 0) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
			if (pctx != NULL) {
				OSSL_PARAM params[2];
				params[0] = OSSL_PARAM_construct_octet_string("context-string",
						(void *)ctx_str, ctx_len);
				params[1] = OSSL_PARAM_construct_end();
				if (EVP_PKEY_CTX_set_params(pctx, params) != 1) {
					sc_log_openssl(context);
					EVP_MD_CTX_free(md_ctx);
					return CKR_MECHANISM_PARAM_INVALID;
				}
			}
#else
			EVP_MD_CTX_free(md_ctx);
			return CKR_MECHANISM_PARAM_INVALID;
#endif
		}
		res = EVP_DigestVerify(md_ctx, signat, signat_len, data, data_len);
	}
	EVP_MD_CTX_free(md_ctx);

	if (res == 1) {
		return CKR_OK;
	} else if (res == 0) {
		sc_log_openssl(context);
		return CKR_SIGNATURE_INVALID;
	} else {
		sc_log_openssl(context);
		return CKR_GENERAL_ERROR;
	}
#else
	(void)pkey; (void)mech; (void)data; (void)data_len; (void)signat; (void)signat_len;
	return CKR_FUNCTION_NOT_SUPPORTED;
#endif
}

static CK_RV
verify_rsa_pss(EVP_PKEY *pkey, CK_MECHANISM_PTR mech, sc_pkcs11_operation_t *md,
		CK_BYTE_PTR data, CK_ULONG data_len,
		CK_BYTE_PTR signat, CK_ULONG signat_len)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	const CK_RSA_PKCS_PSS_PARAMS *param = NULL;
	EVP_MD *mgf_md = NULL, *pss_md = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	unsigned char digest[EVP_MAX_MD_SIZE];
	int sLen, md_size, res;

	sc_log(context, "Trying to verify RSA-PSS using EVP");

	if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA)
		return CKR_KEY_TYPE_INCONSISTENT;

	rv = sc_pkcs11_validate_pss_params(mech);
	if (rv != CKR_OK) {
		sc_log(context, "Invalid PSS mechanism parameters");
		return rv;
	}

	param = (const CK_RSA_PKCS_PSS_PARAMS *)mech->pParameter;
	mgf_md = mgf1_md(param->mgf);
	pss_md = hash_mech_md(param->hashAlg);
	if (mgf_md == NULL || pss_md == NULL) {
		rv = CKR_MECHANISM_PARAM_INVALID;
		goto end;
	}

	md_size = EVP_MD_size(pss_md);
	if (md_size <= 0) {
		sc_log_openssl(context);
		rv = CKR_GENERAL_ERROR;
		goto end;
	}

	/* for the mechanisms with hash algorithm, the data
	 * is already added to the hash buffer, so we need
	 * to finish the hash operation here
	 */
	if (mech->mechanism != CKM_RSA_PKCS_PSS) {
		EVP_MD_CTX *md_ctx = DIGEST_CTX(md);
		unsigned int tmp_len;

		if (!md_ctx || !EVP_DigestFinal(md_ctx, digest, &tmp_len)) {
			sc_log_openssl(context);
			rv = CKR_GENERAL_ERROR;
			goto end;
		}
		data = digest;
		data_len = tmp_len;
	}

	if (data_len != (CK_ULONG)md_size) {
		rv = CKR_SIGNATURE_INVALID;
		goto end;
	}

	/* special mode - autodetect sLen from signature */
	/* https://github.com/openssl/openssl/blob/master/crypto/rsa/rsa_pss.c */
	/* there is no way to pass negative value here, we using maximal value for this */
	if (param->sLen == ((CK_ULONG)1) << (sizeof(CK_ULONG) * CHAR_BIT - 1)) {
		sLen = RSA_PSS_SALTLEN_AUTO;
	} else {
		int pkey_bits = EVP_PKEY_bits(pkey);
		size_t em_len = (pkey_bits > 0) ? (size_t)(pkey_bits - 1 + 7) / 8 : (size_t)EVP_PKEY_size(pkey);
		size_t max_sLen = (em_len >= (size_t)md_size + 2) ? (em_len - md_size - 2) : 0;

		if (param->sLen > max_sLen) {
			rv = CKR_MECHANISM_PARAM_INVALID;
			goto end;
		}
		sLen = (int)param->sLen;
	}

	ctx = sc_evp_pkey_ctx_new(context, pkey);
	if (ctx == NULL) {
		sc_log_openssl(context);
		rv = CKR_HOST_MEMORY;
		goto end;
	}

	if (EVP_PKEY_verify_init(ctx) != 1 ||
			EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) != 1 ||
			EVP_PKEY_CTX_set_signature_md(ctx, pss_md) != 1 ||
			EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, sLen) != 1 ||
			EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, mgf_md) != 1) {
		sc_log_openssl(context);
		sc_log(context, "Failed to initialize EVP_PKEY_CTX");
		rv = CKR_GENERAL_ERROR;
		goto end;
	}

	res = EVP_PKEY_verify(ctx, signat, signat_len, data, data_len);
	if (res == 1) {
		rv = CKR_OK;
	} else if (res == 0) {
		sc_log_openssl(context);
		rv = CKR_SIGNATURE_INVALID;
	} else {
		sc_log_openssl(context);
		rv = CKR_GENERAL_ERROR;
	}

end:
	EVP_PKEY_CTX_free(ctx);
	sc_evp_md_free(mgf_md);
	sc_evp_md_free(pss_md);
	sc_log(context, "Returning %lu", rv);
	return rv;
}

static CK_RV
verify_rsa_raw(EVP_PKEY *pkey, int pad,
		CK_BYTE_PTR data, CK_ULONG data_len,
		CK_BYTE_PTR signat, CK_ULONG signat_len)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	unsigned char *rsa_out = NULL;
	size_t rsa_outlen = 0;
	int pkey_size = 0, res;
	EVP_PKEY_CTX *ctx = NULL;

	sc_log(context, "Trying to verify using low-level API");

	if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA)
		return CKR_KEY_TYPE_INCONSISTENT;

	ctx = sc_evp_pkey_ctx_new(context, pkey);
	if (ctx == NULL) {
		sc_log_openssl(context);
		return CKR_HOST_MEMORY;
	}

	if (EVP_PKEY_verify_recover_init(ctx) != 1 ||
			EVP_PKEY_CTX_set_rsa_padding(ctx, pad) != 1) {
		sc_log_openssl(context);
		goto end;
	}

	pkey_size = EVP_PKEY_size(pkey);
	if (pkey_size <= 0) {
		sc_log_openssl(context);
		goto end;
	}
	rsa_outlen = (size_t)pkey_size;
	rsa_out = calloc(1, rsa_outlen);
	if (rsa_out == NULL) {
		rv = CKR_HOST_MEMORY;
		goto end;
	}
	res = EVP_PKEY_verify_recover(ctx, rsa_out, &rsa_outlen, signat, signat_len);
	if (res == 1) {
		if (rsa_outlen == data_len &&
				(data_len == 0 || (data != NULL && memcmp(rsa_out, data, data_len) == 0)))
			rv = CKR_OK;
		else
			rv = CKR_SIGNATURE_INVALID;
	} else if (res == 0 || res == -1) {
		/* OpenSSL returns 0 and LibreSSL returns -1 on RSA recovery/padding failure */
		sc_log_openssl(context);
		sc_log(context, "EVP_PKEY_verify_recover(): Signature invalid");
		rv = CKR_SIGNATURE_INVALID;
	} else {
		sc_log_openssl(context);
		sc_log(context, "EVP_PKEY_verify_recover() returned %d", res);
	}

end:
	free(rsa_out);
	EVP_PKEY_CTX_free(ctx);
	return rv;
}

CK_RV
sc_pkcs11_verify_data(const CK_BYTE_PTR pubkey, CK_ULONG pubkey_len,
		const CK_BYTE_PTR pubkey_params, CK_ULONG pubkey_params_len,
		CK_MECHANISM_PTR mech, sc_pkcs11_operation_t *md,
		CK_BYTE_PTR data, CK_ULONG data_len,
		CK_BYTE_PTR signat, CK_ULONG signat_len)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	EVP_PKEY *pkey = NULL;
	const unsigned char *pubkey_tmp = NULL;

	if (mech == NULL)
		return CKR_ARGUMENTS_BAD;

	if (mech->mechanism == CKM_GOSTR3410) {
#if !defined(OPENSSL_NO_EC)
		return gostr3410_verify_data(pubkey, pubkey_len,
				pubkey_params, pubkey_params_len,
				data, data_len, signat, signat_len);
#else
		(void)pubkey_params, (void)pubkey_params_len; /* no warning */
		return CKR_FUNCTION_NOT_SUPPORTED;
#endif
	}

	if (pubkey == NULL || pubkey_len > LONG_MAX)
		return CKR_ARGUMENTS_BAD;

	/*
	 * PKCS#11 does not define CKA_VALUE for public keys, and different cards
	 * return either the raw or spki versions as defined in PKCS#15
	 * And we need to support more then just RSA.
	 * We can use d2i_PUBKEY which works for SPKI and any key type.
	 */
	pubkey_tmp = pubkey; /* pass in so pubkey pointer is not modified */

	pkey = sc_d2i_pubkey(context, &pubkey_tmp, (long)pubkey_len);
	if (pkey == NULL) {
		sc_log_openssl(context);
		return CKR_GENERAL_ERROR;
	}

	switch (mech->mechanism) {
	case CKM_SHA1_RSA_PKCS:
	case CKM_MD5_RSA_PKCS:
	case CKM_RIPEMD160_RSA_PKCS:
	case CKM_SHA224_RSA_PKCS:
	case CKM_SHA256_RSA_PKCS:
	case CKM_SHA384_RSA_PKCS:
	case CKM_SHA512_RSA_PKCS:
		rv = verify_evp_md(pkey, EVP_PKEY_RSA, md, signat, signat_len);
		break;
	case CKM_ECDSA_SHA1:
	case CKM_ECDSA_SHA224:
	case CKM_ECDSA_SHA256:
	case CKM_ECDSA_SHA384:
	case CKM_ECDSA_SHA512:
		if (md != NULL)
			rv = verify_evp_md(pkey, EVP_PKEY_EC, md, signat, signat_len);
		else
			rv = verify_ecdsa(pkey, mech, data, data_len, signat, signat_len);
		break;
	case CKM_ECDSA:
		if (md == NULL)
			rv = verify_ecdsa(pkey, mech, data, data_len, signat, signat_len);
		else
			rv = CKR_ARGUMENTS_BAD;
		break;
	case CKM_EDDSA:
#ifdef EVP_PKEY_ML_DSA_44
	case CKM_ML_DSA:
#endif
#ifdef EVP_PKEY_SLH_DSA_SHA2_128S
	case CKM_SLH_DSA:
#endif
		rv = verify_digest_verify(pkey, mech, data, data_len, signat, signat_len);
		break;
	case CKM_RSA_PKCS_PSS:
	case CKM_SHA1_RSA_PKCS_PSS:
	case CKM_SHA224_RSA_PKCS_PSS:
	case CKM_SHA256_RSA_PKCS_PSS:
	case CKM_SHA384_RSA_PKCS_PSS:
	case CKM_SHA512_RSA_PKCS_PSS:
		rv = verify_rsa_pss(pkey, mech, md, data, data_len, signat, signat_len);
		break;
	case CKM_RSA_PKCS:
		rv = verify_rsa_raw(pkey, RSA_PKCS1_PADDING, data, data_len, signat, signat_len);
		break;
	case CKM_RSA_X_509:
		rv = verify_rsa_raw(pkey, RSA_NO_PADDING, data, data_len, signat, signat_len);
		break;
	default:
		rv = CKR_ARGUMENTS_BAD;
		break;
	}

	EVP_PKEY_free(pkey);
	return rv;
}

/*
 * Encrypt data with a public key in software, as C_Verify does.
 * Only CKM_RSA_PKCS, CKM_RSA_X_509 and CKM_RSA_PKCS_OAEP are supported.
 */
CK_RV
sc_pkcs11_encrypt_data(const CK_BYTE_PTR pubkey, CK_ULONG pubkey_len,
		CK_MECHANISM_PTR mech,
		CK_BYTE_PTR data, CK_ULONG data_len,
		CK_BYTE_PTR out, CK_ULONG_PTR out_len)
{
	CK_RV rv = CKR_GENERAL_ERROR;
	EVP_PKEY *pkey = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	const unsigned char *pubkey_tmp = pubkey;
	unsigned char *padded = NULL;
	const CK_RSA_PKCS_OAEP_PARAMS *oaep = NULL;
	EVP_MD *oaep_md = NULL, *mgf_md = NULL;
	unsigned char *label = NULL;
	size_t len;
	int padding;

	if (out_len == NULL || mech == NULL)
		return CKR_ARGUMENTS_BAD;

	switch (mech->mechanism) {
	case CKM_RSA_PKCS:
		padding = RSA_PKCS1_PADDING;
		break;
	case CKM_RSA_X_509:
		padding = RSA_NO_PADDING;
		break;
	case CKM_RSA_PKCS_OAEP:
		padding = RSA_PKCS1_OAEP_PADDING;
		rv = sc_pkcs11_validate_oaep_params(mech);
		if (rv != CKR_OK)
			return rv;
		oaep = (const CK_RSA_PKCS_OAEP_PARAMS *)mech->pParameter;
		/* OpenSSL takes the label length as an int */
		if (oaep->ulSourceDataLen > INT_MAX)
			return CKR_MECHANISM_PARAM_INVALID;
		break;
	default:
		return CKR_MECHANISM_INVALID;
	}

	if (pubkey == NULL || pubkey_len > LONG_MAX)
		return CKR_ARGUMENTS_BAD;

	pkey = sc_d2i_pubkey(context, &pubkey_tmp, (long)pubkey_len);
	if (pkey == NULL) {
		sc_log_openssl(context);
		return CKR_GENERAL_ERROR;
	}
	if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
		rv = CKR_KEY_TYPE_INCONSISTENT;
		goto end;
	}

	if (oaep != NULL) {
		oaep_md = hash_mech_md(oaep->hashAlg);
		mgf_md = mgf1_md(oaep->mgf);
		if (oaep_md == NULL || mgf_md == NULL) {
			rv = CKR_MECHANISM_PARAM_INVALID;
			goto end;
		}
	}

	len = EVP_PKEY_size(pkey);
	/* PKCS#1 v1.5 padding takes at least 11 bytes, OAEP 2 * hLen + 2 bytes */
	if ((padding == RSA_PKCS1_PADDING && (len < 11 || data_len > len - 11)) ||
			(padding == RSA_NO_PADDING && data_len > len) ||
			(padding == RSA_PKCS1_OAEP_PADDING &&
					(len < 2 * (size_t)EVP_MD_size(oaep_md) + 2 ||
							data_len > len - 2 * (size_t)EVP_MD_size(oaep_md) - 2))) {
		rv = CKR_DATA_LEN_RANGE;
		goto end;
	}
	if (out == NULL) {
		*out_len = len;
		rv = CKR_OK;
		goto end;
	}
	if (*out_len < len) {
		*out_len = len;
		rv = CKR_BUFFER_TOO_SMALL;
		goto end;
	}

	/* Raw RSA input shorter than the modulus gets leading zeros */
	if (padding == RSA_NO_PADDING && data_len < len) {
		padded = calloc(1, len);
		if (padded == NULL) {
			rv = CKR_HOST_MEMORY;
			goto end;
		}
		memcpy(padded + len - data_len, data, data_len);
		data = padded;
		data_len = len;
	}

	ctx = sc_evp_pkey_ctx_new(context, pkey);
	if (ctx == NULL || EVP_PKEY_encrypt_init(ctx) != 1 ||
			EVP_PKEY_CTX_set_rsa_padding(ctx, padding) != 1) {
		sc_log_openssl(context);
		goto end;
	}
	if (oaep != NULL) {
		if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, oaep_md) != 1 ||
				EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, mgf_md) != 1) {
			sc_log_openssl(context);
			goto end;
		}
		if (oaep->ulSourceDataLen > 0) {
			/* OpenSSL takes ownership of the label */
			label = OPENSSL_malloc(oaep->ulSourceDataLen);
			if (label == NULL) {
				rv = CKR_HOST_MEMORY;
				goto end;
			}
			memcpy(label, oaep->pSourceData, oaep->ulSourceDataLen);
			if (EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, label,
					    (int)oaep->ulSourceDataLen) != 1) {
				OPENSSL_free(label);
				sc_log_openssl(context);
				goto end;
			}
		}
	}
	if (EVP_PKEY_encrypt(ctx, out, &len, data, data_len) != 1) {
		sc_log_openssl(context);
		goto end;
	}
	*out_len = len;
	rv = CKR_OK;

end:
	sc_evp_md_free(oaep_md);
	sc_evp_md_free(mgf_md);
	free(padded);
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pkey);
	return rv;
}
#endif
