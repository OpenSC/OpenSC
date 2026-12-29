/*
 * sc-hsm-tool.c: SmartCard-HSM Management Tool
 *
 * Copyright (C) 2001  Juha Yrjölä <juha.yrjola@iki.fi>
 * Copyright (C) 2012 www.CardContact.de, Andreas Schwier, Minden, Germany
 * Copyright (C) 2018-2019 GSMK - Gesellschaft für Sichere Mobile Kommunikation mbH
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

#include <stdio.h>
#include <stdlib.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <sys/stat.h>

/* Requires openssl for dkek import */
#include <openssl/opensslv.h>

#include <openssl/opensslconf.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include "fread_to_eof.h"
#include "libopensc/asn1.h"
#include "libopensc/card-sc-hsm.h"
#include "libopensc/cardctl.h"
#include "libopensc/log.h"
#include "libopensc/opensc.h"
#include "libopensc/sc-ossl-compat.h"
#include "pkcs15init/pkcs15-init.h"
#include "util.h"

static const char *app_name = "sc-hsm-tool";

static const char magic[] = "Salted__";

static struct sc_aid sc_hsm_aid = { { 0xE8,0x2B,0x06,0x01,0x04,0x01,0x81,0xC3,0x1F,0x02,0x01 }, 11 };

static int	opt_wait = 0;
static char *opt_reader = NULL;
static char *opt_label = NULL;
static int	verbose = 0;

// Some reasonable maximums
#define MAX_KEY 1500

#define SEED_LENGTH 16

enum {
	OPT_SO_PIN = 0x100,
	OPT_PIN,
	OPT_TRANSPORT_PIN,
	OPT_RETRY,
	OPT_NO_RRC,
	OPT_NO_PIN_RESET,
	OPT_REPLACE_PKA_KEY,
	OPT_REQUIRE_PKA_AND_PIN,
	OPT_KEY_USE_COUNTER,
	OPT_CREATE_DKEK_KEY_DOMAIN,
	OPT_DELETE_KEY_DOMAIN,
	OPT_CLEAR_KEK,
	OPT_BIO1,
	OPT_BIO2,
	OPT_PASSWORD,
	OPT_PASSWORD_SHARES_THRESHOLD,
	OPT_PASSWORD_SHARES_TOTAL
};

// clang-format off
static const struct option options[] = {
	{ "initialize",			0, NULL,		'X' },
	{ "create-dkek-share",		1, NULL,		'C' },
	{ "import-dkek-share",		1, NULL,		'I' },
#ifdef PRINT_DKEK_SHARE
	{ "print-dkek-share",		1, NULL,		'P' },
#endif
	{ "wrap-key",			1, NULL,		'W' },
	{ "unwrap-key",			1, NULL,		'U' },
	{ "generate-key",		1, NULL,		'G' },
	{ "public-key-auth",		1, NULL,		'K' },
	{ "required-pub-keys",		1, NULL,		'n' },
	{ "replace-key-allowed",	0, NULL,		OPT_REPLACE_PKA_KEY },
	{ "require-pka-and-pin",	0, NULL,		OPT_REQUIRE_PKA_AND_PIN },
	{ "export-for-pub-key-auth",	1, NULL,		'e' },
	{ "register-public-key",	1, NULL,		'g' },
	{ "public-key-auth-status",	0, NULL,		'S' },
	{ "dkek-shares",		1, NULL,		's' },
	{ "key-domain",			1, NULL,		'd' },
	{ "key-use-counter",		1, NULL,		OPT_KEY_USE_COUNTER },
	{ "create-dkek-key-domain",	1, NULL,		OPT_CREATE_DKEK_KEY_DOMAIN },
	{ "delete-key-domain",		0, NULL,		OPT_DELETE_KEY_DOMAIN },
	{ "clear-kek",			0, NULL,		OPT_CLEAR_KEK },
	{ "so-pin",			1, NULL,		OPT_SO_PIN },
	{ "pin",			1, NULL,		OPT_PIN },
	{ "transport-pin",		1, NULL,		OPT_TRANSPORT_PIN },
	{ "pin-retry",			1, NULL,		OPT_RETRY },
	{ "no-rrc",			0, NULL,		OPT_NO_RRC },
	{ "no-pin-reset",		0, NULL,		OPT_NO_PIN_RESET },
	{ "bio-server1",		1, NULL,		OPT_BIO1 },
	{ "bio-server2",		1, NULL,		OPT_BIO2 },
	{ "password",			1, NULL,		OPT_PASSWORD },
	{ "pwd-shares-threshold",	1, NULL,		OPT_PASSWORD_SHARES_THRESHOLD },
	{ "pwd-shares-total",		1, NULL,		OPT_PASSWORD_SHARES_TOTAL },
	{ "key-reference",		1, NULL,		'i' },
	{ "label",			1, NULL,		'l' },
	{ "force",			0, NULL,		'f' },
	{ "reader",			1, NULL,		'r' },
	{ "wait",			0, NULL,		'w' },
	{ "verbose",			0, NULL,		'v' },
	{ NULL, 0, NULL, 0 }
};
// clang-format on

static const char *option_help[] = {
		"Initialize token",
		"Create DKEK key share and save to <filename>",
		"Import DKEK key share <filename>",
#ifdef PRINT_DKEK_SHARE
		"Print HEX of DKEK key share <filename>",
#endif
		"Wrap key and save to <filename>",
		"Unwrap key read from <filename>",
		"Generate key with specified <keyspec>",
		"Use public key authentication, set total number of public keys",
		"Number of public keys required for authentication [1]",
		"Replacing a public key allowed after authentication",
		"Require public key authentication and PIN verification",
		"Export key for public key authentication",
		"Register public key for public key authentication (PKA file)",
		"Show status of public key authentication",
		"Number of DKEK shares [No DKEK]",
		"Key domain index or number of key domain slots",
		"Key use counter initial value",
		"Create DKEK key domain",
		"Delete key domain",
		"Delete key encryption key in key domain",
		"Define security officer PIN (SO-PIN)",
		"Define user PIN",
		"Define transport PIN",
		"Define user PIN retry counter",
		"Disable RESET RETRY COUNTER support",
		"No PIN reset in RESET RETRY COUNTER command",
		"AID of biometric server for template 1 (hex)",
		"AID of biometric server for template 2 (hex)",
		"Define password for DKEK share",
		"Define threshold for number of password shares required for reconstruction",
		"Define number of password shares",
		"Key reference for key wrap/unwrap/export",
		"Token label for --initialize",
		"Force replacement of key and certificate",
		"Uses reader number <arg> [0]",
		"Wait for a card to be inserted",
		"Verbose operation, may be used several times",
		"",
};

typedef struct {
	BIGNUM * x;
	BIGNUM * y;
} secret_share_t;

/**
 * Generate a prime number
 *
 * The internal CPRNG is seeded using the provided seed value.
 *
 * @param prime Pointer for storage of prime number
 * @param s Secret to share
 * @param bits Bit size of prime
 * @param rngSeed Seed value for CPRNG
 * @param rngSeedLength Length of Seed value for CPRNG
 *
 */
static int generatePrime(BIGNUM *prime, const BIGNUM *s, const int bits, unsigned char *rngSeed, const unsigned int rngSeedLength)
{
	int max_rounds = 1000;

	// Seed the RNG
	RAND_seed(rngSeed, rngSeedLength);

	// Clear the prime value
	BN_clear(prime);

	do {
		// Generate random prime
		BN_generate_prime_ex(prime, bits, 1, NULL, NULL, NULL);
	} while ((BN_ucmp(prime, s) == -1) && (max_rounds-- > 0));	// If prime < s or not reached 1000 tries

	if (max_rounds > 0)
		return 0;
	else
		return -1; // We could not find a prime number
}



/**
 * Helper method to calculate the y-value
 * for a given x-value and a polynomial
 *
 * @param x X-value
 * @param polynomial The underlying polynomial
 * @param t Threshold (determines the degree of the polynomial)
 * @param prime Prime for finite field arithmetic
 * @param y Pointer for storage of calculated y-value
 */
static void calculatePolynomialValue(const BIGNUM *x, BIGNUM **polynomial, const unsigned char t, const BIGNUM *prime, BIGNUM *y)
{
	BIGNUM **pp;
	BIGNUM *temp;
	BIGNUM *exponent;

	unsigned long exp;
	BN_CTX *bn_ctx;

	// Create context for temporary variables of OpenSSL engine
	bn_ctx = BN_CTX_new();

	temp = BN_new();
	exponent = BN_new();

	// Set y to ZERO
	BN_zero(y);

	/* Initialize the result using the secret value at position 0 of the polynomial */
	pp = polynomial;
	BN_copy(y, *pp);

	pp++;

	for (exp = 1; exp < t; exp++) {

		BN_copy(temp, x);

		BN_set_word(exponent, exp);
		// temp = x^exponent mod prime
		BN_mod_exp(temp, x, exponent, prime, bn_ctx);
		// exponent = temp * a = a * x^exponent mod prime
		BN_mod_mul(exponent, temp, *pp, prime, bn_ctx);
		// add the temp value from exponent to y
		BN_copy(temp, y);
		BN_mod_add(y, temp, exponent, prime, bn_ctx);
		pp++;
	}

	BN_clear_free(temp);
	BN_clear_free(exponent);

	BN_CTX_free(bn_ctx);
}



/**
 * Create shares depending on the provided parameters
 *
 * @param s Secret value to share
 * @param t Threshold needed to reconstruct the secret
 * @param n Total number of shares
 * @param prime Prime for finite field arithmetic
 * @param shares Pointer for storage of calculated shares (must be big enough to hold n shares)
 */
static int createShares(const BIGNUM *s, const unsigned char t, const unsigned char n,	const BIGNUM *prime, secret_share_t *shares)
{
	// Array representing the polynomial a(x) = s + a_1 * x + ... + a_n-1 * x^n-1 mod p
	BIGNUM **polynomial = malloc(n * sizeof(BIGNUM *));
	BIGNUM **pp;
	unsigned long i;
	secret_share_t *sp;

	if (!polynomial)
		return -1;

	// Set the secret value as the constant part of the polynomial
	pp = polynomial;
	*pp = BN_new();
	BN_copy(*pp, s);
	pp++;

	// Initialize and generate some random values for coefficients a_x in the remaining polynomial
	for (i = 1; i < t; i++) {
		*pp = BN_new();
		BN_rand_range(*pp, prime);
		pp++;
	}

	sp = shares;
	// Now calculate n secret shares
	for (i = 1; i <= n; i++) {
		sp->x = BN_new();
		sp->y = BN_new();
		BN_set_word((sp->x), i);
		calculatePolynomialValue(sp->x, polynomial, t, prime, (sp->y));
		sp++;
	}

	// Deallocate the resource of the polynomial
	pp = polynomial;
	for (i = 0; i < t; i++) {
		BN_clear_free(*pp);
		pp++;
	}

	free(polynomial);

	return 0;
}



/**
 * Reconstruct secret using the provided shares
 *
 * @param shares Shares used to reconstruct secret (should contain t entries)
 * @param t Threshold used to reconstruct the secret
 * @param prime Prime for finite field arithmetic
 * @param s Pointer for storage of calculated secret
 */
static int reconstructSecret(secret_share_t *shares, unsigned char t, const BIGNUM *prime, BIGNUM *s)
{
	unsigned char i;
	unsigned char j;
	int res = 0;

	// Array representing the polynomial a(x) = s + a_1 * x + ... + a_n-1 * x^n-1 mod p
	BIGNUM **bValue = malloc(t * sizeof(BIGNUM *));
	BIGNUM **pbValue;
	BIGNUM * numerator;
	BIGNUM * denominator;
	BIGNUM * temp;
	secret_share_t *sp_i;
	secret_share_t *sp_j;
	BN_CTX *ctx;

	if (!bValue)
		return -1;

	// Initialize
	pbValue = bValue;
	for (i = 0; i < t; i++) {
		*pbValue = BN_new();
		pbValue++;
	}

	numerator = BN_new();
	denominator = BN_new();
	temp = BN_new();

	// Create context for temporary variables of engine
	ctx = BN_CTX_new();

	pbValue = bValue;
	sp_i = shares;
	for (i = 0; i < t; i++) {

		BN_one(numerator);
		BN_one(denominator);

		sp_j = shares;

		for (j = 0; j < t; j++) {

			if (i == j) {
				sp_j++;
				continue;
			}

			BN_mul(numerator, numerator, (sp_j->x), ctx);
			BN_sub(temp, (sp_j->x), (sp_i->x));
			BN_mul(denominator, denominator, temp, ctx);

			sp_j++;
		}

		/*
		 * Use the modular inverse value of the denominator for the
		 * multiplication
		 */
		if (BN_mod_inverse(denominator, denominator, prime, ctx) == NULL ) {
			res = -1;
			goto out;
		}

		BN_mod_mul(*pbValue, numerator, denominator, prime, ctx);

		pbValue++;
		sp_i++;
	}

	/*
	 * Calculate the secret by multiplying all y-values with their
	 * corresponding intermediate values
	 */
	pbValue = bValue;
	sp_i = shares;
	BN_zero(s);
	for (i = 0; i < t; i++) {

		BN_mul(temp, (sp_i->y), *pbValue, ctx);
		BN_add(s, s, temp);
		pbValue++;
		sp_i++;
	}

	// Perform modulo operation and copy result
	BN_nnmod(temp, s, prime, ctx);
	BN_copy(s, temp);

out:
	BN_clear_free(numerator);
	BN_clear_free(denominator);
	BN_clear_free(temp);

	BN_CTX_free(ctx);

	// Deallocate the resource of the polynomial
	pbValue = bValue;
	for (i = 0; i < t; i++) {
		BN_clear_free(*pbValue);
		pbValue++;
	}

	free(bValue);

	return res;
}



/**
 * Helper method to free allocated resources
 *
 * @param shares Shares to be freed
 * @param n Total number of shares to freed
 */
static int cleanUpShares(secret_share_t *shares, unsigned char n)
{
	int i;
	secret_share_t *sp;

	sp = shares;
	for (i = 0; i < n; i++) {
		BN_clear_free((sp->x));
		BN_clear_free((sp->y));
		sp++;
	}

	free(shares);

	return 0;
}

#ifndef _WIN32
/* ANSI control sequences */
#define ANSI_CSI	      "\033["
#define ANSI_ERASE_SCREEN     ANSI_CSI "2J"
#define ANSI_ERASE_SCROLLBACK ANSI_CSI "3J"
#define ANSI_CURSOR_HOME      ANSI_CSI "H"
#endif

void clearScreen()
{
#ifdef _WIN32
	/* built-in command of the command interpreter */
	if (system("cls")) {
		fprintf(stderr, "Clearing the screen failed\n");
	}
#else
	if (!isatty(fileno(stdout))) {
		return;
	}
	/* do not run a program found through PATH */
	fputs(ANSI_ERASE_SCREEN ANSI_ERASE_SCROLLBACK ANSI_CURSOR_HOME, stdout);
	fflush(stdout);
#endif
}



void waitForEnterKeyPressed()
{
	int c;

	fflush(stdout);
	while ((c = getchar()) != '\n' && c != EOF) {
	}
}

static void
print_dkek_info(sc_cardctl_sc_hsm_key_domain_t *kdinfo)
{
	if (kdinfo->type == 0) {
		printf("%3i: DKEK shares     : %d\n", (int)kdinfo->key_domain_idx + 1, kdinfo->dkek_shares);
		if (kdinfo->outstanding_shares > 0) {
			printf("     DKEK import pending, %d share(s) still missing\n", kdinfo->outstanding_shares);
		} else {
			printf("     Key Check Value : ");
			util_hex_dump(stdout, kdinfo->key_check_value, 8, NULL);
			printf("\n");
		}
	} else {
		printf("%3i: XKEK Domain UID : ", (int)kdinfo->key_domain_idx + 1);
		util_hex_dump(stdout, kdinfo->key_domain_uid, sizeof(kdinfo->key_domain_uid), NULL);
		printf("\n");
		printf("     Key Check Value : ");
		util_hex_dump(stdout, kdinfo->key_check_value, sizeof(kdinfo->key_check_value), NULL);
		printf("\n");
	}
}

static void
print_info(sc_card_t *card)
{
	int r;
	struct sc_pin_cmd_data data;
	sc_cardctl_sc_hsm_key_domain_t dkekinfo;
	sc_path_t path;
	sc_file_t *file = NULL;

	u8 major, minor, opt;

	sc_path_set(&path, SC_PATH_TYPE_DF_NAME, sc_hsm_aid.value, sc_hsm_aid.len, 0, 0);
	r = sc_select_file(card, &path, &file);

	if (r != SC_SUCCESS) {
		fprintf(stderr, "Failed to select application: %s\n", sc_strerror(r));
		return;
	}

	if (!file || !file->prop_attr || file->prop_attr_len < 2 || file->prop_attr_len == 3) {
		sc_file_free(file);
		return;
	}

	major = file->prop_attr[file->prop_attr_len - 2];
	minor = file->prop_attr[file->prop_attr_len - 1];
	printf("Version              : %d.%d\n", (int)major, (int)minor);

	if (file->prop_attr_len > 2) {	/* Version >= 2.0 */
		opt = file->prop_attr[file->prop_attr_len - 4];
		if (opt != 0) {
			printf("Config options       :\n");
			if (opt & INIT_RRC_ENABLED) {
				if (opt & INIT_RRC_UNBLOCK) {
					printf("  User PIN unblock with SO-PIN enabled\n");
				} else {
					printf("  User PIN unblock and reset with SO-PIN enabled\n");
				}
			}
			if (opt & INIT_TRANSPORT_PIN) {
				printf("  Transport-PIN mode enabled\n");
			}
			if (opt & INIT_SESSION_PIN) {
				printf("  Session-PIN with biometric matching enabled\n");
			}
			if (opt & INIT_REPLACE_PKA_KEY) {
				printf("  Public Key Authentication keys can be replaced after authentication\n");
			}
			if (opt & INIT_REQ_PKA_AND_PIN) {
				printf("  Public Key Authentication and PIN verification enforced\n");
			}
		}

		/* Try to update SO-PIN info from card */
		memset(&data, 0, sizeof(data));
		data.cmd = SC_PIN_CMD_GET_INFO;
		data.pin_type = SC_AC_CHV;
		data.pin_reference = ID_SO_PIN;

		r = sc_pin_cmd(card, &data);
		if (r == SC_ERROR_DATA_OBJECT_NOT_FOUND) {
			printf("SmartCard-HSM has never been initialized. Please use --initialize to set SO-PIN and user PIN.\n");
		} else {
			if (data.pin1.tries_left == 0) {
				printf("SO-PIN locked\n");
			} else {
				printf("SO-PIN tries left    : %d\n", data.pin1.tries_left);
			}
			/* Try to update PIN info from card */
			memset(&data, 0, sizeof(data));
			data.cmd = SC_PIN_CMD_GET_INFO;
			data.pin_type = SC_AC_CHV;
			data.pin_reference = ID_USER_PIN;

			r = sc_pin_cmd(card, &data);
			if (r == SC_ERROR_CARD_CMD_FAILED) {
				printf("Public key authentication active.\n");
			} else if (r == SC_ERROR_REF_DATA_NOT_USABLE) {
				printf("Transport-PIN active. Please change to user selected PIN first.\n");
			} else {
				if (data.pin1.tries_left == 0) {
					printf("User PIN locked\n");
				} else {
					printf("User PIN tries left  : %d\n", data.pin1.tries_left);
				}
			}
		}
	} else {	/* Version < 2.0 */
		/* Try to update PIN info from card */
		memset(&data, 0, sizeof(data));
		data.cmd = SC_PIN_CMD_GET_INFO;
		data.pin_type = SC_AC_CHV;
		data.pin_reference = ID_USER_PIN;

		r = sc_pin_cmd(card, &data);

		if (r == SC_ERROR_REF_DATA_NOT_USABLE) {
			printf("SmartCard-HSM has never been initialized. Please use --initialize to set SO-PIN and user PIN.\n");
		} else {
			if (data.pin1.tries_left == 0) {
				printf("User PIN locked\n");
			} else {
				printf("User PIN tries left  : %d\n", data.pin1.tries_left);
			}
		}
	}
	sc_file_free(file);

	int header = 0;
	for (int i = 0; i < 256; i++) {
		memset(&dkekinfo, 0, sizeof(dkekinfo));
		dkekinfo.key_domain_idx = (u8)i;

		r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, (void *)&dkekinfo);

		if (r == SC_ERROR_INS_NOT_SUPPORTED || r == SC_ERROR_INCORRECT_PARAMETERS) { // Not supported or not initialized for key shares
			break;
		}
		if (header == 0) {
			printf("Key domain(s):\n");
			header++;
		}

		if (r == SC_ERROR_DATA_OBJECT_NOT_FOUND) { // Not supported or not initialized for key shares
			printf("%3i: Empty\n", i + 1);
		} else if (r < 0) {
			fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, *) failed with %s\n", sc_strerror(r));
		}

		if (r == SC_SUCCESS) {
			print_dkek_info(&dkekinfo);
		}
	}
}

static int
initialize(sc_card_t *card, const char *so_pin, const char *user_pin, int retry_counter, const int options,
		const char *bio1, const char *bio2, int dkek_shares, const int key_domains,
		signed char num_of_pub_keys, u8 required_pub_keys, const char *label)
{
	sc_cardctl_sc_hsm_init_param_t param;
	size_t len;
	char *_so_pin = NULL, *_user_pin = NULL;
	int r, res = -1;

	memset(&param, 0, sizeof(param));

	if (num_of_pub_keys != -1 && (num_of_pub_keys < 1 || num_of_pub_keys > 90)) {
		fprintf(stderr, "Total number of public keys for authentication must be between 1 and 90\n");
		return -1;
	}
	if (required_pub_keys < 1 || required_pub_keys > 90) {
		fprintf(stderr, "Number of public keys required for authentication must be between 1 and 90\n");
		return -1;
	}
	if (num_of_pub_keys != -1 && required_pub_keys > num_of_pub_keys) {
		fprintf(stderr, "Required public keys must be <= total number of public keys\n");
		return -1;
	}

	if (so_pin == NULL) {
		printf("Enter SO-PIN (16 hexadecimal characters) : ");
		if (util_getpass(&_so_pin, NULL, stdin) < 0) {
			fprintf(stderr, "Error reading SO-PIN\n");
			goto out;
		}
		printf("\n");
	} else {
		_so_pin = (char *)so_pin;
	}

	len = sizeof(param.init_code);
	r = sc_hex_to_bin(_so_pin, param.init_code, &len);
	if (r < 0) {
		fprintf(stderr, "Error decoding initialization code (%s)\n", sc_strerror(r));
		goto out;
	}

	if (len != 8) {
		fprintf(stderr, "SO-PIN must be a hexadecimal string of 16 characters\n");
		goto out;
	}

	if (user_pin != NULL) {
		if (strlen(user_pin) >= 4 && strncasecmp(user_pin, "ask:", 4) == 0) {
			printf("Enter initial User-PIN (6 - 16 characters) : ");
			if (util_getpass(&_user_pin, NULL, stdin) < 0) {
				fprintf(stderr, "Error reading User-PIN\n");
				goto out;
			}
			printf("\n");
		} else {
			_user_pin = (char *)user_pin;
		}
		param.user_pin_len = strlen(_user_pin);

		if (param.user_pin_len < 6) {
			fprintf(stderr, "PIN must be at least 6 characters long\n");
			goto out;
		}

		if (param.user_pin_len > 16) {
			fprintf(stderr, "PIN must not be longer than 16 characters\n");
			goto out;
		}

		if ((param.user_pin_len == 6) && (retry_counter > 3)) {
			fprintf(stderr, "Retry counter must not exceed 3 for a 6 digit PIN. Use a longer PIN for a higher retry counter.\n");
			goto out;
		}

		if ((param.user_pin_len == 7) && (retry_counter > 5)) {
			fprintf(stderr, "Retry counter must not exceed 5 for a 7 digit PIN. Use a longer PIN for a higher retry counter.\n");
			goto out;
		}

		if (retry_counter > 10) {
			fprintf(stderr, "Retry counter must not exceed 10\n");
			goto out;
		}
		param.user_pin = (u8 *)_user_pin;

		param.user_pin_retry_counter = (u8)retry_counter;
	}

	if (bio1) {
		param.bio1.len = sizeof(param.bio1.value);
		r = sc_hex_to_bin(bio1, param.bio1.value, &param.bio1.len);
		if (r < 0) {
			fprintf(stderr, "Error decoding AID of biometric server for template 1 (%s)\n", sc_strerror(r));
			goto out;
		}
	} else {
		param.bio1.len = 0;
	}
	if (bio2) {
		param.bio2.len = sizeof(param.bio2.value);
		r = sc_hex_to_bin(bio2, param.bio2.value, &param.bio2.len);
		if (r < 0) {
			fprintf(stderr, "Error decoding AID of biometric server for template 2 (%s)\n", sc_strerror(r));
			goto out;
		}
	} else {
		param.bio2.len = 0;
	}

	param.options[0] = (u8)(options >> 8);
	param.options[1] = (u8)options;
	if (param.bio1.len || param.bio2.len) {
		param.options[1] |= 0x04; /* Session-PIN enabled with clear on reset */
	}

	param.dkek_shares = (char)dkek_shares;
	param.key_domains = (u8)key_domains;
	param.num_of_pub_keys = (signed char)num_of_pub_keys; /* guaranteed in [-1,90] */
	param.required_pub_keys = (u8)required_pub_keys; /* guaranteed in [1,90] */
	param.label = (char *)label;

	r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_INITIALIZE, (void *)&param);
	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_INITIALIZE, *) failed with %s\n", sc_strerror(r));
		goto out;
	}

	res = 0;
out:
	if (so_pin == NULL && _so_pin) {
		sc_mem_clear(_so_pin, strlen(_so_pin));
		free(_so_pin);
	}
	if (user_pin != NULL && _user_pin != user_pin && _user_pin) {
		sc_mem_clear(_user_pin, strlen(_user_pin));
		free(_user_pin);
	}
	sc_mem_clear(&param, sizeof(param));

	return res;
}



static int recreate_password_from_shares(char **pwd, int *pwdlen, int num_of_password_shares)
{
	int r, i;
	int shares_created = 0;
	BIGNUM *prime = NULL;
	BIGNUM *secret = NULL;
	BIGNUM *p;
	char inbuf[64];
	unsigned char bin[64];
	size_t binlen = 0;
	unsigned char *ip;
	secret_share_t *shares = NULL;
	secret_share_t *sp;
	int ret = -1;

	if (num_of_password_shares < 2) {
		fprintf(stderr, "--pwd-shares-total must 2 or larger\n");
		return -1;
	}

	// Allocate data buffer for the shares
	shares = calloc(num_of_password_shares, sizeof(secret_share_t));
	if (!shares)
		return -1;

	/*
	 * Initialize prime and secret
	 */
	prime = BN_new();
	secret = BN_new();
	if (!prime || !secret) {
		goto err;
	}

	printf("\nDeciphering the DKEK for import into the SmartCard-HSM requires %i key custodians", num_of_password_shares);
	printf("\nto present their share. Only the first key custodian needs to enter the public prime.");
	printf("\nPlease remember to present the share id as well as the share value.");
	printf("\n\nPlease enter prime: ");
	memset(inbuf, 0, sizeof(inbuf));
	if (fgets(inbuf, sizeof(inbuf), stdin) == NULL) {
		fprintf(stderr, "Input aborted\n");
		goto err;
	}
	inbuf[strcspn(inbuf, "\n")] = '\0';
	binlen = sizeof(bin);
	if (sc_hex_to_bin(inbuf, bin, &binlen) < 0) {
		fprintf(stderr, "Invalid hex for prime\n");
		goto err;
	}
	BN_bin2bn(bin, (int)binlen, prime);

	sp = shares;
	for (i = 0; i < num_of_password_shares; i++) {
		clearScreen();

		printf("Press <enter> to enter share %i of %i\n\n", i + 1, num_of_password_shares);
		waitForEnterKeyPressed();

		clearScreen();

		sp->x = BN_new();
		sp->y = BN_new();
		if (!sp->x || !sp->y)
			goto err;
		shares_created++;

		printf("Share %i of %i\n\n", i + 1, num_of_password_shares);

		printf("Please enter share ID: ");
		memset(inbuf, 0, sizeof(inbuf));
		if (fgets(inbuf, sizeof(inbuf), stdin) == NULL) {
			fprintf(stderr, "Input aborted\n");
			goto err;
		}
		inbuf[strcspn(inbuf, "\n")] = '\0';
		p = (sp->x);
		BN_hex2bn(&p, inbuf);

		printf("Please enter share value: ");
		memset(inbuf, 0, sizeof(inbuf));
		if (fgets(inbuf, sizeof(inbuf), stdin) == NULL) {
			fprintf(stderr, "Input aborted\n");
			goto err;
		}
		inbuf[strcspn(inbuf, "\n")] = '\0';
		binlen = sizeof(bin);
		if (sc_hex_to_bin(inbuf, bin, &binlen) < 0) {
			fprintf(stderr, "Invalid hex for share value\n");
			goto err;
		}
		BN_bin2bn(bin, (int)binlen, (sp->y));

		sp++;
	}

	clearScreen();

	r = reconstructSecret(shares, num_of_password_shares, prime, secret);
	if (r < 0) {
		printf("\nError during reconstruction of secret. Wrong shares?\n");
		goto err;
	}

	if (BN_num_bytes(secret) > (int)sizeof(inbuf)) {
		fprintf(stderr, "Reconstructed secret exceeds buffer size\n");
		goto err;
	}

	/*
	 * Encode the secret value
	 */
	ip = (unsigned char *) inbuf;
	*pwdlen = BN_bn2bin(secret, ip);
	*pwd = calloc(1, *pwdlen);
	if (*pwd) {
		memcpy(*pwd, ip, *pwdlen);
		ret = 0;
	}

err:
	if (shares) {
		cleanUpShares(shares, shares_created);
	}
	if (prime) {
		BN_clear_free(prime);
	}
	if (secret) {
		BN_clear_free(secret);
	}
	sc_mem_clear(inbuf, sizeof(inbuf));
	sc_mem_clear(bin, sizeof(bin));

	return ret;
}

static int
ensure_login(sc_card_t *card, const char *pin)
{
	struct sc_pin_cmd_data data = {0};
	char *lpin;
	int r;

	data.cmd = SC_PIN_CMD_GET_INFO;
	data.pin_type = SC_AC_CHV;
	data.pin_reference = ID_USER_PIN;

	r = sc_pin_cmd(card, &data);

	if (r < 0) {
		fprintf(stderr, "PIN status query failed with %s\n", sc_strerror(r));
		return -1;
	}

	if (data.pin1.logged_in == SC_PIN_STATE_LOGGED_IN) {
		return 0;
	}

	lpin = NULL;
	if (pin == NULL) {
		printf("Enter User PIN : ");
		if (util_getpass(&lpin, NULL, stdin) < 0) {
			fprintf(stderr, "Error reading password\n");
			return -1;
		}
		printf("\n");
	} else {
		lpin = (char *)pin;
	}

	memset(&data, 0, sizeof(data));
	data.cmd = SC_PIN_CMD_VERIFY;
	data.pin_type = SC_AC_CHV;
	data.pin_reference = ID_USER_PIN;
	data.pin1.data = (unsigned char *)lpin;
	data.pin1.len = strlen(lpin);

	r = sc_pin_cmd(card, &data);

	if (pin == NULL) {
		sc_mem_clear(lpin, strlen(lpin));
		free(lpin);
	}

	if (r < 0) {
		fprintf(stderr, "PIN verification failed with %s\n", sc_strerror(r));
		return -1;
	}

	return 0;
}

static int
create_dkek_key_domain(sc_card_t *card, const char *pin, const int kdidx, const int shares)
{
	sc_cardctl_sc_hsm_key_domain_t dkekinfo;
	int r;

	if (kdidx < 1) {
		fprintf(stderr, "Must define the key domain with --key-domain <no>\n");
		return -1;
	}

	r = ensure_login(card, pin);
	if (r < 0) {
		return -1;
	}

	memset(&dkekinfo, 0, sizeof(dkekinfo));
	dkekinfo.operation = SC_HSM_MANAGE_KEY_DOMAIN_CREATE_DKEK_KEY_DOMAIN;
	dkekinfo.dkek_shares = (u8)shares;
	dkekinfo.key_domain_idx = (u8)(kdidx - 1);

	r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, (void *)&dkekinfo);

	if (r == SC_ERROR_INS_NOT_SUPPORTED) {
		fprintf(stderr, "Not supported by card or card not initialized for key share usage\n");
		return -1;
	}

	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, *) failed with %s\n", sc_strerror(r));
		return -1;
	}
	printf("DKEK Key Domain created\n");
	print_dkek_info(&dkekinfo);
	return 0;
}

static int
delete_key_domain(sc_card_t *card, const char *pin, const int kdidx)
{
	sc_cardctl_sc_hsm_key_domain_t dkekinfo;
	int r;

	r = ensure_login(card, pin);
	if (r < 0) {
		return -1;
	}

	memset(&dkekinfo, 0, sizeof(dkekinfo));
	dkekinfo.operation = SC_HSM_MANAGE_KEY_DOMAIN_DELETE_KEY_DOMAIN;
	dkekinfo.key_domain_idx = (u8)(kdidx - 1);

	r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, (void *)&dkekinfo);

	if (r == SC_ERROR_INS_NOT_SUPPORTED) {
		fprintf(stderr, "Not supported by card or card not initialized for key share usage\n");
		return -1;
	}

	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, *) failed with %s\n", sc_strerror(r));
		return -1;
	}
	printf("DKEK Key Domain deleted\n");
	return 0;
}

static int
clear_key_encryption_key(sc_card_t *card, const char *pin, const int kdidx)
{
	sc_cardctl_sc_hsm_key_domain_t dkekinfo;
	int r;

	if (kdidx < 1) {
		fprintf(stderr, "Must define the key domain with --key-domain <no>\n");
		return -1;
	}

	r = ensure_login(card, pin);
	if (r < 0) {
		return -1;
	}

	memset(&dkekinfo, 0, sizeof(dkekinfo));
	dkekinfo.operation = SC_HSM_MANAGE_KEY_DOMAIN_CLEAR_KEK;
	dkekinfo.key_domain_idx = (u8)(kdidx - 1);

	r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, (void *)&dkekinfo);

	if (r == SC_ERROR_INS_NOT_SUPPORTED) {
		fprintf(stderr, "Not supported by card or card not initialized for key share usage\n");
		return -1;
	}

	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, *) failed with %s\n", sc_strerror(r));
		return -1;
	}
	printf("Key Encryption Key cleared\n");
	print_dkek_info(&dkekinfo);
	return 0;
}

static int
import_dkek_share(sc_card_t *card, const char *pin, int kdidx, const char *inf, int iter, const char *password, int num_of_password_shares)
{
	sc_cardctl_sc_hsm_key_domain_t dkekinfo;
	EVP_CIPHER_CTX *bn_ctx = NULL;
	FILE *in = NULL;
	u8 filebuff[64],key[EVP_MAX_KEY_LENGTH], iv[EVP_MAX_IV_LENGTH],outbuff[64];
	char *pwd = NULL;
	int r, outlen, pwdlen;

	// login not required when importing the DKEK share into the default key domain
	if (kdidx > 0) {
		if (pin != NULL) {
			r = ensure_login(card, pin);
			if (r < 0) {
				return -1;
			}
		}
		kdidx--;
	}

	if (inf == NULL) {
		fprintf(stderr, "No file name specified for DKEK share\n");
		return -1;
	}

	in = fopen(inf, "rb");

	if (in == NULL) {
		perror(inf);
		return -1;
	}

	if (fread(filebuff, 1, sizeof(filebuff), in) != sizeof(filebuff)) {
		perror(inf);
		fclose(in);
		return -1;
	}

	fclose(in);

	if (memcmp(filebuff, magic, sizeof(magic) - 1)) {
		fprintf(stderr, "File %s is not a DKEK share\n", inf);
		return -1;
	}

	if (password == NULL) {

		if (num_of_password_shares == -1) {
			printf("Enter password to decrypt DKEK share : ");
			if (util_getpass(&pwd, NULL, stdin) < 0) {
				fprintf(stderr, "Error reading password\n");
				return -1;
			}
			pwdlen = (int)strlen(pwd);
			printf("\n");
		} else {
			r = recreate_password_from_shares(&pwd, &pwdlen, num_of_password_shares);
			sc_log_openssl(card->ctx);
			if (r < 0) {
				return -1;
			}
		}

	} else {
		pwd = (char *) password;
		pwdlen = (int)strlen(password);
	}

	printf("Deciphering DKEK share, please wait...\n");
	EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), filebuff + 8, (u8 *)pwd, pwdlen, iter, key, iv);
	OPENSSL_cleanse(pwd, pwdlen);

	if (password == NULL) {
		free(pwd);
	}

	bn_ctx = EVP_CIPHER_CTX_new();
	if (!bn_ctx ||
			!EVP_DecryptInit_ex(bn_ctx, EVP_aes_256_cbc(), NULL, key, iv) ||
			!EVP_DecryptUpdate(bn_ctx, outbuff, &outlen, filebuff + 16, sizeof(filebuff) - 16) ||
			!EVP_DecryptFinal_ex(bn_ctx, outbuff + outlen, &r)) {
		sc_log_openssl(card->ctx);
		EVP_CIPHER_CTX_free(bn_ctx);
		OPENSSL_cleanse(key, sizeof(key));
		fprintf(stderr, "Error decrypting DKEK share. Password correct ?\n");
		return -1;
	}
	EVP_CIPHER_CTX_free(bn_ctx);
	OPENSSL_cleanse(key, sizeof(key));

	memset(&dkekinfo, 0, sizeof(dkekinfo));
	memcpy(dkekinfo.dkek_share, outbuff, sizeof(dkekinfo.dkek_share));
	dkekinfo.operation = SC_HSM_MANAGE_KEY_DOMAIN_IMPORT_DKEK_SHARE;
	dkekinfo.key_domain_idx = (u8)kdidx;

	OPENSSL_cleanse(outbuff, sizeof(outbuff));

	r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, (void *)&dkekinfo);

	OPENSSL_cleanse(&dkekinfo.dkek_share, sizeof(dkekinfo.dkek_share));

	if (r == SC_ERROR_INS_NOT_SUPPORTED) {			// Not supported or not initialized for key shares
		fprintf(stderr, "Not supported by card or card not initialized for key share usage\n");
		return -1;
	}

	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_MANAGE_KEY_DOMAIN, *) failed with %s\n", sc_strerror(r));
		return -1;
	}
	printf("DKEK share imported\n");
	print_dkek_info(&dkekinfo);
	return 0;
}

static int print_dkek_share(sc_card_t *card, const char *inf, int iter, const char *password, int num_of_password_shares)
{
	// hex output can be used in the SCSH shell with the
	// decrypt_keyblob.js file
	sc_cardctl_sc_hsm_key_domain_t dkekinfo;
	EVP_CIPHER_CTX *bn_ctx = NULL;
	FILE *in = NULL;
	u8 filebuff[64],key[EVP_MAX_KEY_LENGTH], iv[EVP_MAX_IV_LENGTH],outbuff[64];
	char *pwd = NULL;
	int r, outlen, pwdlen;
	u8 i;

	if (inf == NULL) {
		fprintf(stderr, "No file name specified for DKEK share\n");
		return -1;
	}

	in = fopen(inf, "rb");

	if (in == NULL) {
		perror(inf);
		return -1;
	}

	if (fread(filebuff, 1, sizeof(filebuff), in) != sizeof(filebuff)) {
		perror(inf);
		fclose(in);
		return -1;
	}

	fclose(in);

	if (memcmp(filebuff, magic, sizeof(magic) - 1)) {
		fprintf(stderr, "File %s is not a DKEK share\n", inf);
		return -1;
	}

	if (password == NULL) {

		if (num_of_password_shares == -1) {
			printf("Enter password to decrypt DKEK share : ");
			if (util_getpass(&pwd, NULL, stdin) < 0) {
				fprintf(stderr, "Error reading password\n");
				return -1;
			}
			pwdlen = (int)strlen(pwd);
			printf("\n");
		} else {
			r = recreate_password_from_shares(&pwd, &pwdlen, num_of_password_shares);
			if (r < 0) {
				return -1;
			}
		}

	} else {
		pwd = (char *) password;
		pwdlen = (int)strlen(password);
	}

	printf("Deciphering DKEK share, please wait...\n");
	EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), filebuff + 8, (u8 *)pwd, pwdlen, iter, key, iv);
	OPENSSL_cleanse(pwd, pwdlen);

	if (password == NULL) {
		free(pwd);
	}

	bn_ctx = EVP_CIPHER_CTX_new();
	if (!bn_ctx ||
			!EVP_DecryptInit_ex(bn_ctx, EVP_aes_256_cbc(), NULL, key, iv) ||
			!EVP_DecryptUpdate(bn_ctx, outbuff, &outlen, filebuff + 16, sizeof(filebuff) - 16) ||
			!EVP_DecryptFinal_ex(bn_ctx, outbuff + outlen, &r)) {
		sc_log_openssl(card->ctx);
		EVP_CIPHER_CTX_free(bn_ctx);
		OPENSSL_cleanse(key, sizeof(key));
		fprintf(stderr, "Error decrypting DKEK share. Password correct ?\n");
		return -1;
	}
	EVP_CIPHER_CTX_free(bn_ctx);
	OPENSSL_cleanse(key, sizeof(key));

	memset(&dkekinfo, 0, sizeof(dkekinfo));
	memcpy(dkekinfo.dkek_share, outbuff, sizeof(dkekinfo.dkek_share));
	dkekinfo.operation = SC_HSM_MANAGE_KEY_DOMAIN_IMPORT_DKEK_SHARE;

	OPENSSL_cleanse(outbuff, sizeof(outbuff));

	printf("DKEK Share HEX: \n\n");

	for (i = 0; i < sizeof(dkekinfo.dkek_share); i++)
	{
	    printf("%02X", dkekinfo.dkek_share[i]);
	}
	printf("\n\n");

	OPENSSL_cleanse(&dkekinfo.dkek_share, sizeof(dkekinfo.dkek_share));

	return 0;
}

static int ask_for_password(char **pwd, int *pwdlen)
{
	char *refpwd = NULL;
	int r = -1;

	printf(	"\nThe DKEK share will be enciphered using a key derived from a user supplied password.\n");
	printf(	"The security of the DKEK share relies on a well chosen and sufficiently long password.\n");
	printf(	"The recommended length is more than 10 characters, which are mixed letters, numbers and\n");
	printf("symbols.\n\n");
	printf(	"Please keep the generated DKEK share file in a safe location. We also recommend to keep a\n");
	printf(	"paper printout, in case the electronic version becomes unavailable. A printable version\n");
	printf(	"of the file can be generated using \"openssl base64 -in <filename>\".\n");

	while (1) {
		printf("Enter password to encrypt DKEK share : ");
		if (util_getpass(pwd, NULL, stdin) < 0) {
			fprintf(stderr, "Error reading password\n");
			goto out;
		}
		printf("\n");
		if (strlen(*pwd) < 6) {
			printf("Password way to short. Please retry.\n");
			OPENSSL_cleanse(*pwd, strlen(*pwd));
			free(*pwd);
			*pwd = NULL;
			continue;
		}
		printf("Please retype password to confirm : ");
		if (util_getpass(&refpwd, NULL, stdin) < 0) {
			fprintf(stderr, "Error reading password\n");
			goto out;
		}
		printf("\n");
		if (strcmp(*pwd, refpwd)) {
			printf("Passwords do not match. Please retry.\n");
			OPENSSL_cleanse(*pwd, strlen(*pwd));
			free(*pwd);
			*pwd = NULL;
			OPENSSL_cleanse(refpwd, strlen(refpwd));
			free(refpwd);
			refpwd = NULL;
			continue;
		}
		*pwdlen = (int)strlen(*pwd);
		break;
	}

	r = 0;
out:
	if (refpwd != NULL) {
		OPENSSL_cleanse(refpwd, strlen(refpwd));
		free(refpwd);
		refpwd = NULL;
	}
	if (r < 0 && *pwd != NULL) {
		OPENSSL_cleanse(*pwd, strlen(*pwd));
		free(*pwd);
		*pwd = NULL;
	}
	return r;
}



static int generate_pwd_shares(sc_card_t *card, char **pwd, int *pwdlen, int password_shares_threshold, int password_shares_total)
{
	int r, i;
	BIGNUM *prime;
	BIGNUM *secret;
	unsigned char buf[64];
	char hex[64];
	int l;

	secret_share_t *shares = NULL;
	secret_share_t *sp;

	u8 rngseed[16];

	if ((password_shares_threshold == -1) || (password_shares_total == -1)) {
		fprintf(stderr, "Must specify both, --pwd-shares-total and --pwd-shares-threshold\n");
		return -1;
	}

	if (password_shares_total < 3) {
		fprintf(stderr, "--pwd-shares-total must be 3 or larger\n");
		return -1;
	}

	if (password_shares_threshold < 2) {
		fprintf(stderr, "--pwd-shares-threshold must 2 or larger\n");
		return -1;
	}

	if (password_shares_threshold > password_shares_total) {
		fprintf(stderr, "--pwd-shares-threshold must be smaller or equal to --pwd-shares-total\n");
		return -1;
	}

	printf(	"\nThe DKEK will be enciphered using a randomly generated 64 bit password.\n");
	printf(	"This password is split using a (%i-of-%i) threshold scheme.\n\n", password_shares_threshold, password_shares_total);

	printf(	"Please keep the generated and encrypted DKEK file in a safe location. We also recommend \n");
	printf(	"to keep a paper printout, in case the electronic version becomes unavailable. A printable version\n");
	printf(	"of the file can be generated using \"openssl base64 -in <filename>\".\n");

	printf("\n\nPress <enter> to continue");

	waitForEnterKeyPressed();

	*pwd = calloc(1, 8);
	*pwdlen = 8;

	r = sc_get_challenge(card, (unsigned char *)*pwd, 8);
	if (r < 0) {
		printf("Error generating random key failed with %s", sc_strerror(r));
		OPENSSL_cleanse(*pwd, *pwdlen);
		free(*pwd);
		return r;
	}
	**pwd &= 0x7F; // Make sure the bit size of the secret is not bigger than 63 bits

	/*
	 * Initialize prime and secret
	 */
	prime = BN_new();
	secret = BN_new();

	/*
	 * Encode the secret value
	 */
	BN_bin2bn((unsigned char *)*pwd, *pwdlen, secret);

	/*
	 * Generate seed and calculate a prime depending on the size of the secret
	 */
	r = sc_get_challenge(card, rngseed, SEED_LENGTH);
	if (r < 0) {
		printf("Error generating random seed failed with %s", sc_strerror(r));
		BN_clear_free(prime);
		BN_clear_free(secret);
		OPENSSL_cleanse(*pwd, *pwdlen);
		free(*pwd);
		return r;
	}

	r = generatePrime(prime, secret, 64, rngseed, SEED_LENGTH);
	if (r < 0) {
		sc_log_openssl(card->ctx);
		BN_clear_free(prime);
		BN_clear_free(secret);
		printf("Error generating valid prime number. Please try again.");
		OPENSSL_cleanse(*pwd, *pwdlen);
		free(*pwd);
		return r;
	}

	// Allocate data buffer for the generated shares
	shares = malloc(password_shares_total * sizeof(secret_share_t));

	if (!shares || 0 > createShares(secret, password_shares_threshold, password_shares_total, prime, shares)) {
		sc_log_openssl(card->ctx);
		printf("Error generating Shares. Please try again.");
		BN_clear_free(prime);
		BN_clear_free(secret);
		OPENSSL_cleanse(*pwd, *pwdlen);
		free(*pwd);
		free(shares);
		return -1;
	}

	sp = shares;
	for (i = 0; i < password_shares_total; i++) {
		clearScreen();

		printf("Press <enter> to display key share %i of %i\n\n", i + 1, password_shares_total);
		waitForEnterKeyPressed();

		clearScreen();

		printf("Share %i of %i\n\n", i + 1, password_shares_total);

		l = BN_bn2bin(prime, buf);
		sc_bin_to_hex(buf, l, hex, 64, ':');
		printf("\nPrime       : %s\n", hex);

		printf("Share ID    : %s\n", BN_bn2dec((sp->x)));
		l = BN_bn2bin((sp->y), buf);
		sc_bin_to_hex(buf, l, hex, 64, ':');
		printf("Share value : %s\n", hex);

		printf("\n\nPlease note ALL values above and press <enter> when finished");
		waitForEnterKeyPressed();

		sp++;
	}

	clearScreen();

	cleanUpShares(shares, password_shares_total);

	BN_clear_free(prime);
	BN_clear_free(secret);

	return 0;
}



static int create_dkek_share(sc_card_t *card, const char *outf, int iter, const char *password, int password_shares_threshold, int password_shares_total)
{
	EVP_CIPHER_CTX *c_ctx = NULL;
	FILE *out = NULL;
	u8 filebuff[64], key[EVP_MAX_KEY_LENGTH], iv[EVP_MAX_IV_LENGTH];
	u8 dkek_share[32];
	char *pwd = NULL;
	int r = 0, outlen, pwdlen = 0;

	if (outf == NULL) {
		fprintf(stderr, "No file name specified for DKEK share\n");
		return -1;
	}

	if (password == NULL) {
		if ((password_shares_threshold == -1) && (password_shares_total == -1)) {
			if (ask_for_password(&pwd, &pwdlen) < 0)
				return -1;
		} else { // create password using threshold scheme
			r = generate_pwd_shares(card, &pwd, &pwdlen, password_shares_threshold, password_shares_total);
		}

	} else {
		pwd = (char *) password;
		pwdlen = (int)strlen(password);
	}

	if (r < 0) {
		fprintf(stderr, "Creating DKEK share failed\n");
		return -1;
	}

	memcpy(filebuff, magic, sizeof(magic) - 1);

	r = sc_get_challenge(card, filebuff + 8, 8);
	if (r < 0) {
		fprintf(stderr, "Error generating random number failed with %s\n", sc_strerror(r));
		if (password == NULL && pwd) {
			OPENSSL_cleanse(pwd, pwdlen);
			free(pwd);
		}
		return -1;
	}

	printf("Enciphering DKEK share, please wait...\n");
	EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), filebuff + 8, (u8 *)pwd, pwdlen, iter, key, iv);

	if (password == NULL && pwd) {
		OPENSSL_cleanse(pwd, pwdlen);
		free(pwd);
		pwd = NULL;
	}

	r = sc_get_challenge(card, dkek_share, sizeof(dkek_share));
	if (r < 0) {
		fprintf(stderr, "Error generating random number failed with %s\n", sc_strerror(r));
		OPENSSL_cleanse(key, sizeof(key));
		return -1;
	}

	c_ctx = EVP_CIPHER_CTX_new();
	if (!c_ctx ||
			!EVP_EncryptInit_ex(c_ctx, EVP_aes_256_cbc(), NULL, key, iv) ||
			!EVP_EncryptUpdate(c_ctx, filebuff + 16, &outlen, dkek_share, sizeof(dkek_share)) ||
			!EVP_EncryptFinal_ex(c_ctx, filebuff + 16 + outlen, &r)) {
		sc_log_openssl(card->ctx);
		EVP_CIPHER_CTX_free(c_ctx);
		fprintf(stderr, "Error encrypting DKEK share\n");
		OPENSSL_cleanse(key, sizeof(key));
		OPENSSL_cleanse(dkek_share, sizeof(dkek_share));
		return -1;
	}
	EVP_CIPHER_CTX_free(c_ctx);
	OPENSSL_cleanse(key, sizeof(key));
	OPENSSL_cleanse(dkek_share, sizeof(dkek_share));

	out = fopen(outf, "wb");

	if (out == NULL) {
		perror(outf);
		return -1;
	}

	if (fwrite(filebuff, 1, sizeof(filebuff), out) != sizeof(filebuff)) {
		perror(outf);
		fclose(out);
		return -1;
	}

	fclose(out);

	printf("DKEK share created and saved to %s\n", outf);
	return 0;
}

struct alg_spec {
	const char *spec;
	int algorithm;
	unsigned int keybits;
};

static const struct alg_spec alg_types_asym[] = {
		{"rsa", SC_ALGORITHM_RSA, 3072},
		{"ec",  SC_ALGORITHM_EC,	0	 },
		{NULL,  -1,		   0   }
};

static int
parse_alg_spec(const struct alg_spec *types, const char *spec, unsigned int *keybits, struct sc_pkcs15_prkey *prkey)
{
	int i, algorithm = -1;
	char *end = NULL;

	for (i = 0; types[i].spec; i++) {
		if (!strncasecmp(spec, types[i].spec, strlen(types[i].spec))) {
			algorithm = types[i].algorithm;
			*keybits = types[i].keybits;
			spec += strlen(types[i].spec);
			break;
		}
	}
	if (algorithm < 0) {
		util_error("Unknown algorithm \"%s\"", spec);
		return SC_ERROR_INVALID_ARGUMENTS;
	}

	if (*spec == '/' || *spec == '-' || *spec == ':')
		spec++;

	if (*spec != '\0') {
		if (isalpha((unsigned char)*spec) && algorithm == SC_ALGORITHM_EC && prkey) {
			if ((prkey->u.ec.params.named_curve = strdup(spec)) == NULL) /* pass EC curve name */
				return SC_ERROR_OUT_OF_MEMORY;
		} else { /* rsa or symmetric key */
			*keybits = (unsigned)strtoul(spec, &end, 10);
			if (end == NULL || *end) {
				util_error("Invalid number of key bits \"%s\"", spec);
				return SC_ERROR_INVALID_ARGUMENTS;
			}
		}
	}

	return algorithm;
}

/*
 * Generate a new private key
 */
static int
generate_key(struct sc_pkcs15_card *p15card, const char *pin, const char *spec, char *label, int kdidx, unsigned long kuc)
{
	struct sc_profile *profile;
	struct sc_pkcs15init_keygen_args keygen_args;
	sc_hsm_keygen_data_t sc_hsm_keygen;
	struct sc_auxiliary_data aux_data;
	unsigned int keybits = 0;
	int r, algorithm = -1;

	memset(&keygen_args, 0, sizeof(keygen_args));
	memset(&sc_hsm_keygen, 0, sizeof(sc_hsm_keygen));

	sc_hsm_keygen.key_domain = kdidx;
	sc_hsm_keygen.key_use_counter = kuc;

	if (spec == NULL) {
		util_error("No key specification given");
		return SC_ERROR_INVALID_ARGUMENTS;
	}

	algorithm = parse_alg_spec(alg_types_asym, spec, &keybits, &keygen_args.prkey_args.key);
	if (algorithm < 0) {
		util_error("Invalid key spec: \"%s\"", spec);
		return SC_ERROR_INVALID_ARGUMENTS;
	}

	keygen_args.prkey_args.label = label;
	keygen_args.prkey_args.key.algorithm = algorithm;
	keygen_args.prkey_args.access_flags |=
			SC_PKCS15_PRKEY_ACCESS_SENSITIVE | SC_PKCS15_PRKEY_ACCESS_ALWAYSSENSITIVE | SC_PKCS15_PRKEY_ACCESS_NEVEREXTRACTABLE | SC_PKCS15_PRKEY_ACCESS_LOCAL;

	aux_data.type = SC_AUX_DATA_TYPE_PROP_KEY_GEN_PARAM;
	aux_data.data.proprietary_key_gen_params = &sc_hsm_keygen;
	keygen_args.prkey_args.aux_data = &aux_data;

	r = ensure_login(p15card->card, pin);
	if (r < 0) {
		return -1;
	}

	r = sc_pkcs15init_bind(p15card->card, "pkcs15", NULL, NULL, &profile);
	if (r < 0) {
		fprintf(stderr, "Could not bind to PKCS#15 for initialization: %s\n", sc_strerror(r));
		return -1;
	}

	r = sc_pkcs15init_generate_key(p15card, profile, &keygen_args, keybits, NULL);

	if (r < 0) {
		fprintf(stderr, "Key generation failed with %s\n", sc_strerror(r));
	}

	sc_pkcs15init_unbind(profile);
	sc_pkcs15_erase_prkey(&keygen_args.prkey_args.key);
	return r;
}

static size_t determineLength(const u8 *tlv, size_t buflen)
{
	const u8 *ptr = tlv;
	unsigned int cla,tag;
	size_t len;

	if (sc_asn1_read_tag(&ptr, buflen, &cla, &tag, &len) != SC_SUCCESS
			|| ptr == NULL) {
		return 0;
	}

	return len + (ptr - tlv);
}



/**
 * Encapsulate data object as TLV object
 *
 * @param tag the one byte tag
 * @param indata the value field
 * @param inlen the length of the value field
 * @param outdata pointer to the allocated memory buffer
 * @param outlen the size of the TLV object
 */
static int wrap_with_tag(u8 tag, u8 *indata, size_t inlen, u8 **outdata, size_t *outlen)
{
	int r = sc_asn1_put_tag(tag, indata, inlen, NULL, 0, NULL);
	if (r < 0)
		return r;
	if (r == 0)
		return SC_ERROR_INVALID_ASN1_OBJECT;

	u8 *ptr = calloc(r, sizeof *ptr);
	if (ptr == NULL) {
		return SC_ERROR_OUT_OF_MEMORY;
	}
	*outdata = ptr;
	*outlen = r;

	return sc_asn1_put_tag(tag, indata, inlen, *outdata, *outlen, NULL);
}

static int
wrap_key(sc_context_t *ctx, struct sc_pkcs15_card *p15card, int keyid, const char *label, const char *outf, const char *pin)
{
	sc_cardctl_sc_hsm_wrapped_key_t wrapped_key;
	sc_path_t path;
	sc_file_t *file = NULL;
	FILE *out = NULL;
	u8 fid[2];
	u8 *ef_prkd = NULL;
	u8 *ef_cert = NULL;
	u8 wrapped_key_buff[MAX_KEY];
	u8 *keyblob = NULL;
	u8 *key = NULL;
	u8 *ptr = NULL;
	size_t key_len = 0, keyblob_len = MAX_KEY;
	int r, ef_prkd_len = 0, ef_cert_len = 0;

	if (label != NULL) {
		struct sc_pkcs15_search_key search_key;
		struct sc_pkcs15_object *found[1];

		memset(&search_key, 0, sizeof(search_key));
		search_key.class_mask = SC_PKCS15_SEARCH_CLASS_PRKEY;
		search_key.label = label;

		r = sc_pkcs15_search_objects(p15card, &search_key, found, 1);

		if (r != 1) {
			fprintf(stderr, "A key with label %s could not be found\n", label);
			return -1;
		}
		keyid = ((struct sc_pkcs15_prkey_info *)found[0]->data)->key_reference;
	}

	if ((keyid < 1) || (keyid > 255)) {
		fprintf(stderr, "Invalid key reference (must be 0 < keyid <= 255)\n");
		return -1;
	}

	if (outf == NULL) {
		fprintf(stderr, "No file name specified for wrapped key\n");
		return -1;
	}

	r = ensure_login(p15card->card, pin);
	if (r < 0) {
		return -1;
	}

	wrapped_key.key_id = keyid;
	wrapped_key.wrapped_key = wrapped_key_buff;
	wrapped_key.wrapped_key_length = sizeof(wrapped_key_buff);

	r = sc_card_ctl(p15card->card, SC_CARDCTL_SC_HSM_WRAP_KEY, (void *)&wrapped_key);

	if (r == SC_ERROR_INS_NOT_SUPPORTED) {			// Not supported or not initialized for key shares
		fprintf(stderr, "Card not initialized for key wrap\n");
		return -1;
	}

	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_WRAP_KEY, *) failed with %s\n", sc_strerror(r));
		return -1;
	}


	fid[0] = PRKD_PREFIX;
	fid[1] = (unsigned char)keyid;
	ef_prkd_len = 0;

	/* Try to select a related EF containing the PKCS#15 description of the key */
	sc_path_set(&path, SC_PATH_TYPE_FILE_ID, fid, sizeof(fid), 0, 0);
	r = sc_select_file(p15card->card, &path, &file);
	if (r == SC_SUCCESS) {
		if (!(ef_prkd = malloc(file->size))) {
			r = -1;
			goto err;
		}

		ef_prkd_len = sc_read_binary(p15card->card, 0, ef_prkd, file->size, 0);
		sc_file_free(file);
		file = NULL;

		if (ef_prkd_len < 0) {
			fprintf(stderr, "Error reading PRKD file %s. Skipping.\n", sc_strerror(ef_prkd_len));
			ef_prkd_len = 0;
		} else {
			ef_prkd_len = (int)determineLength(ef_prkd, ef_prkd_len);
		}
	}
	keyblob_len += ef_prkd_len;

	fid[0] = EE_CERTIFICATE_PREFIX;
	fid[1] = (unsigned char)keyid;
	ef_cert_len = 0;

	/* Try to select a related EF containing the certificate for the key */
	sc_path_set(&path, SC_PATH_TYPE_FILE_ID, fid, sizeof(fid), 0, 0);
	r = sc_select_file(p15card->card, &path, &file);

	if (r == SC_SUCCESS) {
		if (!(ef_cert = malloc(file->size))) {
			r = -1;
			goto err;
		}
		ef_cert_len = sc_read_binary(p15card->card, 0, ef_cert, file->size, 0);

		if (ef_cert_len < 0) {
			fprintf(stderr, "Error reading certificate %s. Skipping\n", sc_strerror(ef_cert_len));
			ef_cert_len = 0;
		} else {
			ef_cert_len = (int)determineLength(ef_cert, ef_cert_len);
		}
	}

	// Encode key in octet string object
	key_len = 0;
	r = wrap_with_tag(0x04, wrapped_key.wrapped_key, wrapped_key.wrapped_key_length,
						&key, &key_len);
	LOG_TEST_GOTO_ERR(ctx, r, "Out of memory");

	keyblob_len = key_len + ef_prkd_len + ef_cert_len;
	if (!(keyblob = malloc(keyblob_len))) {
		r = -1;
		goto err;
	}

	ptr = keyblob;
	memcpy(ptr, key, key_len);
	ptr += key_len;

	free(key);
	key = NULL;
	key_len = 0;

	// Add private key description
	if (ef_prkd_len > 0) {
		memcpy(ptr, ef_prkd, ef_prkd_len);
		ptr += ef_prkd_len;
	}

	// Add certificate
	if (ef_cert_len > 0) {
		memcpy(ptr, ef_cert, ef_cert_len);
		ptr += ef_cert_len;
	}

	// Encode key, key description and certificate object in sequence
	r = wrap_with_tag(0x30, keyblob, ptr - keyblob, &key, &key_len);
	LOG_TEST_GOTO_ERR(ctx, r, "Out of memory");

	out = fopen(outf, "wb");

	if (out == NULL) {
		perror(outf);
		r = -1;
		goto err;
	}

	if (fwrite(key, 1, key_len, out) != key_len) {
		perror(outf);
		r = -1;
	}

	fclose(out);
err:
	free(key);
	free(keyblob);
	free(ef_cert);
	free(ef_prkd);
	sc_file_free(file);
	sc_mem_clear(wrapped_key_buff, sizeof(wrapped_key_buff));
	return r;
}



static int update_ef(sc_card_t *card, u8 prefix, u8 id, int erase, const u8 *buf, size_t buflen)
{
	sc_file_t *file = NULL;
	sc_path_t path;
	u8 fid[2];
	int r;

	fid[0] = prefix;
	fid[1] = id;

	sc_path_set(&path, SC_PATH_TYPE_FILE_ID, fid, 2, 0, -1);

	r = sc_select_file(card, &path, NULL);

	if ((r == SC_SUCCESS) && erase) {
		sc_delete_file(card, &path);
		r = SC_ERROR_FILE_NOT_FOUND;
	}

	if (r == SC_ERROR_FILE_NOT_FOUND) {
		file = sc_file_new();
		file->id = (path.value[0] << 8) | path.value[1];
		file->type = SC_FILE_TYPE_WORKING_EF;
		file->ef_structure = SC_FILE_EF_TRANSPARENT;
		file->size = (size_t) 0;
		file->status = SC_FILE_STATUS_ACTIVATED;
		r = sc_create_file(card, file);
		sc_file_free(file);
		if (r < 0) {
			return r;
		}
	}

	r = sc_update_binary(card, 0, buf, buflen, 0);

	if (r < 0) {
		return r;
	}
	return 0;
}

static int
determine_free_id(sc_card_t *card, u8 range)
{
	u8 filelist[MAX_EXT_APDU_LENGTH];
	int filelistlength, i, j;

	LOG_FUNC_CALLED(card->ctx);

	filelistlength = sc_list_files(card, filelist, sizeof(filelist));
	LOG_TEST_RET(card->ctx, filelistlength, "Could not enumerate file and key identifier");

	for (j = 0; j < 256; j++) {
		for (i = 0; i + 1 < filelistlength; i += 2) {
			if ((filelist[i] == range) && (filelist[i + 1] == j)) {
				break;
			}
		}
		if (i >= filelistlength) {
			LOG_FUNC_RETURN(card->ctx, j);
		}
	}
	LOG_FUNC_RETURN(card->ctx, SC_ERROR_NOT_ENOUGH_MEMORY);
}

static int unwrap_key(sc_card_t *card, int keyid, const char *inf, const char *pin, int force)
{
	sc_cardctl_sc_hsm_wrapped_key_t wrapped_key;
	u8 *keyblob = NULL;
	const u8 *ptr, *prkd, *cert;
	sc_path_t path;
	u8 fid[2];
	unsigned int cla, tag;
	int r;
	size_t keybloblen, len, olen, prkd_len, cert_len;

	if (keyid == -1) {
		r = determine_free_id(card, KEY_PREFIX);
		if (r < 0) {
			fprintf(stderr, "Could not determine a free key reference\n");
			return -1;
		}
		keyid = r;
	} else if ((keyid < 1) || (keyid > 255)) {
		fprintf(stderr, "Invalid key reference (must be 0 < keyid <= 255)\n");
		return -1;
	}

	if (inf == NULL) {
		fprintf(stderr, "No file name specified for wrapped key\n");
		return -1;
	}

	if (!fread_to_eof(inf, &keyblob, &keybloblen)) {
		perror(inf);
		r = -1;
		goto err;
	}

	ptr = keyblob;
	if ((sc_asn1_read_tag(&ptr, keybloblen, &cla, &tag, &len) != SC_SUCCESS)
		   	|| ((cla & SC_ASN1_TAG_CONSTRUCTED) != SC_ASN1_TAG_CONSTRUCTED)
		   	|| (tag != SC_ASN1_TAG_SEQUENCE) ){
		fprintf(stderr, "Invalid wrapped key format (Outer sequence).\n");
		r = -1;
		goto err;
	}

	if ((sc_asn1_read_tag(&ptr, len, &cla, &tag, &olen) != SC_SUCCESS)
		   	|| ((cla & SC_ASN1_TAG_CONSTRUCTED) == SC_ASN1_TAG_CONSTRUCTED)
		   	|| (tag != SC_ASN1_TAG_OCTET_STRING) ){
		fprintf(stderr, "Invalid wrapped key format (Key binary).\n");
		r = -1;
		goto err;
	}

	if ((size_t)(ptr - keyblob) > keybloblen || olen > keybloblen - (size_t)(ptr - keyblob)) {
		fprintf(stderr, "Invalid wrapped key format (Key length mismatch).\n");
		r = -1;
		goto err;
	}

	wrapped_key.wrapped_key = (u8 *)ptr;
	wrapped_key.wrapped_key_length = olen;

	ptr += olen;
	if ((size_t)(ptr - keyblob) < keybloblen) {
		prkd = ptr;
		prkd_len = determineLength(ptr, keybloblen - (size_t)(ptr - keyblob));
		if (prkd_len > keybloblen - (size_t)(ptr - keyblob)) {
			fprintf(stderr, "Invalid wrapped key format (PRKD length mismatch).\n");
			r = -1;
			goto err;
		}
	} else {
		prkd = NULL;
		prkd_len = 0;
	}

	ptr += prkd_len;
	if ((size_t)(ptr - keyblob) < keybloblen) {
		cert = ptr;
		cert_len = determineLength(ptr, keybloblen - (size_t)(ptr - keyblob));
		if (cert_len > keybloblen - (size_t)(ptr - keyblob)) {
			fprintf(stderr, "Invalid wrapped key format (Cert length mismatch).\n");
			r = -1;
			goto err;
		}
	} else {
		cert = NULL;
		cert_len = 0;
	}

	printf("Wrapped key contains:\n");
	printf("  Key blob\n");
	if (prkd_len > 0) {
		printf("  Private Key Description (PRKD)\n");
	}
	if (cert_len > 0) {
		printf("  Certificate\n");
	}

	if ((prkd_len > 0) && !force) {
		fid[0] = PRKD_PREFIX;
		fid[1] = (unsigned char)keyid;

		/* Try to select a related EF containing the PKCS#15 description of the key */
		sc_path_set(&path, SC_PATH_TYPE_FILE_ID, fid, sizeof(fid), 0, 0);
		r = sc_select_file(card, &path, NULL);

		if (r == SC_SUCCESS) {
			fprintf(stderr, "Found existing private key description in EF with fid %02x%02x. Please remove key first, select unused key reference or use --force.\n", fid[0], fid[1]);
			r = -1;
			goto err;
		}
	}

	if ((cert_len > 0) && !force) {
		fid[0] = EE_CERTIFICATE_PREFIX;
		fid[1] = (unsigned char)keyid;

		/* Try to select a related EF containing the certificate */
		sc_path_set(&path, SC_PATH_TYPE_FILE_ID, fid, sizeof(fid), 0, 0);
		r = sc_select_file(card, &path, NULL);

		if (r == SC_SUCCESS) {
			fprintf(stderr, "Found existing certificate in EF with fid %02x%02x. Please remove certificate first, select unused key reference or use --force.\n", fid[0], fid[1]);
			r = -1;
			goto err;
		}
	}

	r = ensure_login(card, pin);
	if (r < 0) {
		r = -1;
		goto err;
	}

	if (force) {
		fid[0] = KEY_PREFIX;
		fid[1] = keyid;

		sc_path_set(&path, SC_PATH_TYPE_FILE_ID, fid, 2, 0, -1);
		sc_delete_file(card, &path);
	}

	wrapped_key.key_id = keyid;

	r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_UNWRAP_KEY, (void *)&wrapped_key);

	if (r == SC_ERROR_INS_NOT_SUPPORTED) {			// Not supported or not initialized for key shares
		fprintf(stderr, "Card not initialized for key wrap\n");
		goto err;
	}

	if (r == SC_ERROR_INCORRECT_PARAMETERS) {			// Not supported or not initialized for key shares
		fprintf(stderr, "Wrapped key does not match DKEK\n");
		goto err;
	}

	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_UNWRAP_KEY, *) failed with %s\n", sc_strerror(r));
		goto err;
	}

	if (prkd_len > 0) {
		r = update_ef(card, PRKD_PREFIX, keyid, force, prkd, prkd_len);

		if (r < 0) {
			fprintf(stderr, "Updating private key description failed with %s\n", sc_strerror(r));
			goto err;
		}
	}

	if (cert_len > 0) {
		r = update_ef(card, EE_CERTIFICATE_PREFIX, keyid, force, cert, cert_len);

		if (r < 0) {
			fprintf(stderr, "Updating certificate failed with %s\n", sc_strerror(r));
			goto err;
		}
	}

	printf("Key successfully imported\n");

err:
	free(keyblob);
	return r;
}

static int export_key(sc_card_t *card, int keyid, const char *outf)
{
	sc_path_t path;
	sc_file_t *file = NULL;
	FILE *outfp = NULL;
	u8 fid[2];
	u8 *ef_cert = NULL;
	u8 *dev_aut_cert = NULL;
	u8 *dica = NULL;
	u8 tag = SC_ASN1_TAG_CONSTRUCTED | SC_ASN1_TAG_SEQUENCE; /* 0x30 */
	int r = 0, ef_cert_len = 0, total_certs_len;
	size_t dev_aut_cert_len = 0, dica_len = 0;
	u8 *data = NULL, *out = NULL, *ptr;
	size_t datalen, outlen;

	if ((keyid < 1) || (keyid > 255)) {
		fprintf(stderr, "Invalid key reference (must be 0 < keyid <= 255)\n");
		return -1;
	}

	fid[0] = EE_CERTIFICATE_PREFIX;
	fid[1] = (unsigned char)keyid;
	ef_cert_len = 0;

	/* Try to select a related EF containing the certificate for the key */
	sc_path_set(&path, SC_PATH_TYPE_FILE_ID, fid, sizeof(fid), 0, 0);
	r = sc_select_file(card, &path, &file);
	if (r != SC_SUCCESS) {
		fprintf(stderr, "Wrong key reference (-i %d)? Failed to select file: %s\n", keyid, sc_strerror(r));
		return -1;
	}

	if (!(ef_cert = malloc(file->size))) {
		r = -1;
		goto err;
	}

	ef_cert_len = sc_read_binary(card, 0, ef_cert, file->size, 0);
	if (ef_cert_len < 0) {
		fprintf(stderr, "Error reading certificate %s. Skipping\n", sc_strerror(ef_cert_len));
		ef_cert_len = 0;
	} else {
		ef_cert_len = (int)determineLength(ef_cert, ef_cert_len);
	}
	sc_file_free(file);
	file = NULL;

	/* C_DevAut */
	fid[0] = 0x2F;
	fid[1] = 0x02;
	dev_aut_cert_len = 0;

	/* Read concatenation of both certificates */
	sc_path_set(&path, SC_PATH_TYPE_FILE_ID, fid, sizeof(fid), 0, 0);
	r = sc_select_file(card, &path, &file);
	if (r != SC_SUCCESS) {
		fprintf(stderr, "Failed to select certificates: %s\n", sc_strerror(r));
		r = -1;
		goto err;
	}

	if (!(dev_aut_cert = malloc(file->size))) {
		r = -1;
		goto err;
	}

	total_certs_len = sc_read_binary(card, 0, dev_aut_cert, file->size, 0);
	if (total_certs_len <= 0) {
		fprintf(stderr, "Error reading certificate: %s\n", sc_strerror(total_certs_len));
		r = -1;
		goto err;
	}

	dev_aut_cert_len = determineLength(dev_aut_cert, total_certs_len);
	if (dev_aut_cert_len == 0 || dev_aut_cert_len >= (size_t)total_certs_len) {
		fprintf(stderr, "Could not determine device issuer certificate\n");
		r = -1;
		goto err;
	}
	dica_len = (size_t)total_certs_len - dev_aut_cert_len;
	if (!(dica = malloc(dica_len))) {
		r = -1;
		goto err;
	}
	memcpy(dica, dev_aut_cert + dev_aut_cert_len, dica_len);

	if ((outfp = fopen(outf, "r"))) {
		fprintf(stderr, "Output file '%s' already exists\n", outf);
		fclose(outfp);
		outfp = NULL;
		r = -1;
		goto err;
	}
	fprintf(stderr, "Warning: Device certificate chain not verified!\n");

	datalen = ef_cert_len + dev_aut_cert_len + dica_len;
	outlen = 8 + datalen;
	if (!(data = malloc(datalen))) {
		fprintf(stderr, "Malloc failed\n");
		r = -1;
		goto err;
	}
	if (!(out = malloc(outlen))) {
		fprintf(stderr, "Malloc failed\n");
		r = -1;
		goto err;
	}
	memcpy(data, ef_cert, ef_cert_len);
	memcpy(data + ef_cert_len, dev_aut_cert, dev_aut_cert_len);
	memcpy(data + ef_cert_len + dev_aut_cert_len, dica, dica_len);

	if ((r = sc_asn1_put_tag(tag, data, datalen, out, outlen, &ptr)) < 0) {
		fprintf(stderr, "Error formatting ASN1 sequence: %s\n", sc_strerror(r));
		r = -1;
		goto err;
	}
	outlen = ptr - out;

	if (!(outfp = fopen(outf, "wb"))) {
		perror(outf);
		r = -1;
		goto err;
	}

	if (fwrite(out, 1, outlen, outfp) != (size_t)outlen) {
		perror(outf);
		r = -1;
	}

err:
	if (outfp)
		fclose(outfp);
	free(out);
	free(data);
	free(dica);
	free(dev_aut_cert);
	free(ef_cert);
	sc_file_free(file);

	return r;
}

static void print_pka_status(const sc_cardctl_sc_hsm_pka_status_t *status)
{
	printf("Number of public keys:     %d\n", status->num_total);
	printf("Missing public keys:       %d\n", status->num_missing);
	printf("Required pubkeys for auth: %d\n", status->num_required);
	printf("Authenticated public keys: %d\n", status->num_authenticated);
}

static int register_public_key(sc_context_t *ctx, sc_card_t *card, const char *inf,
		const char *pin)
{
	int r = 0;
	sc_cardctl_sc_hsm_pka_register_t pka_register;

	memset(&pka_register, 0, sizeof(pka_register));

	if (!fread_to_eof(inf, &pka_register.buf, &pka_register.buflen)) {
		r = -1;
		goto err;
	}

	/* The card requires an authenticated session before it will accept a
	 * public key (SmartCard-HSM: PUK_AUTH 'Add' checks the security status),
	 * so log in first as the other write operations here do. */
	r = ensure_login(card, pin);
	if (r < 0) {
		r = -1;
		goto err;
	}

	r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_REGISTER_PUBLIC_KEY, &pka_register);
	if (r == SC_ERROR_INS_NOT_SUPPORTED) { /* Not supported or not initialized for public key registration */
		fprintf(stderr, "Card not initialized for public key registration\n");
		r = -1;
		goto err;
	}
	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_REGISTER_PUBLIC_KEY, *) failed with %s\n", sc_strerror(r));
		r = -1;
		goto err;
	}

	print_pka_status(&pka_register.new_status);

	r = 0;
	/* fall-through */

err:
	free(pka_register.buf);
	pka_register.buf = NULL;
	return r;
}



static int public_key_auth_status(sc_context_t *ctx, sc_card_t *card)
{
	int r;
	sc_cardctl_sc_hsm_pka_status_t status;

	r = sc_card_ctl(card, SC_CARDCTL_SC_HSM_PUBLIC_KEY_AUTH_STATUS, &status);
	if (r == SC_ERROR_INS_NOT_SUPPORTED) { /* Not supported or not initialized for public key registration */
		fprintf(stderr, "Card not initialized for public key registration\n");
		return -1;
	}
	if (r < 0) {
		fprintf(stderr, "sc_card_ctl(*, SC_CARDCTL_SC_HSM_PUBLIC_KEY_AUTH_STATUS, *) failed with %s\n", sc_strerror(r));
		return -1;
	}

	print_pka_status(&status);

	return 0;
}

int main(int argc, char *argv[])
{
	int err = 0, r, c, long_optind = 0;
	int action_count = 0;
	int do_initialize = 0;
	int do_import_dkek_share = 0;
	int do_print_dkek_share = 0;
	int do_create_dkek_share = 0;
	int do_create_dkek_key_domain = 0;
	int do_delete_key_domain = 0;
	int do_clear_kek = 0;
	int do_wrap_key = 0;
	int do_unwrap_key = 0;
	int do_generate_key = 0;
	int do_export_key = 0;
	int do_register_public_key = 0;
	int do_public_key_auth_status = 0;
	const char *opt_so_pin = NULL;
	const char *opt_pin = NULL;
	const char *opt_filename = NULL;
	const char *opt_password = NULL;
	const char *opt_bio1 = NULL;
	const char *opt_bio2 = NULL;
	const char *opt_keyspec = NULL;
	int opt_retry_counter = 3;
	int opt_no_rrc = 0;
	int opt_num_of_pub_keys = -1;
	int opt_required_pub_keys = 1;
	int opt_dkek_shares = -1;
	int opt_key_domain = 0;
	unsigned long opt_key_use_counter = 0;
	int opt_key_reference = -1;
	int opt_password_shares_threshold = -1;
	int opt_password_shares_total = -1;
	int opt_force = 0;
	int opt_iter = 10000000;
	int initopts = INIT_RRC_ENABLED;
	sc_context_param_t ctx_param;
	sc_context_t *ctx = NULL;
	sc_card_t *card = NULL;
	struct sc_pkcs15_card *p15card = NULL;

	while (1) {
		c = getopt_long(argc, argv, "XC:I:P:W:U:G:K:n:e:g:Ss:d:i:fr:wv", options, &long_optind);
		if (c == -1)
			break;
		if (c == '?')
			util_print_usage_and_die(app_name, options, option_help, NULL);
		switch (c) {
		case 'X':
			do_initialize = 1;
			action_count++;
			break;
		case 'C':
			do_create_dkek_share = 1;
			opt_filename = optarg;
			action_count++;
			break;
		case 'I':
			do_import_dkek_share = 1;
			opt_filename = optarg;
			action_count++;
			break;
		case 'P':
			do_print_dkek_share = 1;
			opt_filename = optarg;
			action_count++;
			break;
		case 'W':
			do_wrap_key = 1;
			opt_filename = optarg;
			action_count++;
			break;
		case 'U':
			do_unwrap_key = 1;
			opt_filename = optarg;
			action_count++;
			break;
		case 'G':
			do_generate_key = 1;
			opt_keyspec = optarg;
			action_count++;
			break;
		case 'K':
			opt_num_of_pub_keys = (int)atol(optarg);
			break;
		case 'n':
			opt_required_pub_keys = (int)atol(optarg);
			break;
		case OPT_REPLACE_PKA_KEY:
			initopts |= INIT_REPLACE_PKA_KEY;
			break;
		case OPT_REQUIRE_PKA_AND_PIN:
			initopts |= INIT_REQ_PKA_AND_PIN;
			break;
		case 'e':
			do_export_key = 1;
			opt_filename = optarg;
			action_count++;
			break;
		case 'g':
			do_register_public_key = 1;
			opt_filename = optarg;
			action_count++;
			break;
		case 'S':
			do_public_key_auth_status = 1;
			action_count++;
			break;
		case OPT_PASSWORD:
			util_get_pin(optarg, &opt_password);
			break;
		case OPT_SO_PIN:
			util_get_pin(optarg, &opt_so_pin);
			break;
		case OPT_TRANSPORT_PIN:
			initopts |= INIT_TRANSPORT_PIN;
			util_get_pin(optarg, &opt_pin);
			break;
		case OPT_PIN:
			util_get_pin(optarg, &opt_pin);
			break;
		case OPT_RETRY:
			opt_retry_counter = (int)atol(optarg);
			break;
		case OPT_NO_RRC:
			opt_no_rrc = 1;
			initopts &= ~INIT_RRC_ENABLED;
			break;
		case OPT_NO_PIN_RESET:
			initopts |= INIT_RRC_UNBLOCK;
			break;
		case OPT_BIO1:
			opt_bio1 = optarg;
			break;
		case OPT_BIO2:
			opt_bio2 = optarg;
			break;
		case OPT_PASSWORD_SHARES_THRESHOLD:
			opt_password_shares_threshold = (int)atol(optarg);
			break;
		case OPT_PASSWORD_SHARES_TOTAL:
			opt_password_shares_total = (int)atol(optarg);
			break;
		case 's':
			opt_dkek_shares = (int)atol(optarg);
			break;
		case 'd':
			opt_key_domain = (int)atol(optarg);
			break;
		case OPT_KEY_USE_COUNTER:
			opt_key_use_counter = strtoul(optarg, NULL, 10);
			break;
		case OPT_CREATE_DKEK_KEY_DOMAIN:
			do_create_dkek_key_domain = 1;
			action_count++;
			opt_dkek_shares = (int)atol(optarg);
			break;
		case OPT_DELETE_KEY_DOMAIN:
			do_delete_key_domain = 1;
			action_count++;
			break;
		case OPT_CLEAR_KEK:
			do_clear_kek = 1;
			action_count++;
			break;
		case 'f':
			opt_force = 1;
			break;
		case 'i':
			opt_key_reference = (int)atol(optarg);
			break;
		case 'r':
			opt_reader = optarg;
			break;
		case 'l':
			opt_label = optarg;
			break;
		case 'v':
			verbose++;
			break;
		case 'w':
			opt_wait = 1;
			break;
		}
	}

	if (opt_key_domain < 0 || opt_key_domain > 255) {
		fprintf(stderr, "Option -d (--key-domains) must be in the range 0 to 255\n");
		exit(1);
	}
	if (!do_initialize && opt_num_of_pub_keys != -1) {
		fprintf(stderr, "Option -K (--public-key-auth) requires option -X\n");
		exit(1);
	}
	if (!do_initialize && opt_required_pub_keys != 1) {
		fprintf(stderr, "Option -n (--required-pub-keys) requires option -X\n");
		exit(1);
	}
	if (!do_initialize && !(initopts & INIT_RRC_ENABLED)) {
		fprintf(stderr, "Option --no-rrc requires option -X\n");
		exit(1);
	}
	if (!do_initialize && (initopts & INIT_RRC_UNBLOCK)) {
		fprintf(stderr, "Option --no-pin-reset requires option -X\n");
		exit(1);
	}
	if (opt_no_rrc && (initopts & INIT_RRC_UNBLOCK)) {
		fprintf(stderr, "Options --no-pin-reset and --no-rrc are mutually exclusive\n");
		exit(1);
	}
	if (do_initialize && do_export_key) {
		fprintf(stderr, "Option -e (--export-for-pub-key-auth) excludes option -X\n");
		exit(1);
	}
	if (do_wrap_key && do_export_key) {
		fprintf(stderr, "Option -e (--export-for-pub-key-auth) excludes option -W\n");
		exit(1);
	}
	if (do_unwrap_key && do_export_key) {
		fprintf(stderr, "Option -e (--export-for-pub-key-auth) excludes option -U\n");
		exit(1);
	}
	if (do_export_key && opt_key_reference == -1) {
		fprintf(stderr, "Option -e (--export-for-pub-key-auth) requires option -i\n");
		exit(1);
	}
	if (do_initialize && do_register_public_key) {
		fprintf(stderr, "Option -g (--register-public-key) excludes option -X\n");
		exit(1);
	}
	if (do_wrap_key && do_register_public_key) {
		fprintf(stderr, "Option -g (--register-public-key) excludes option -W\n");
		exit(1);
	}
	if (do_unwrap_key && do_register_public_key) {
		fprintf(stderr, "Option -g (--register-public-key) excludes option -U\n");
		exit(1);
	}
	if (do_export_key && do_register_public_key) {
		fprintf(stderr, "Option -g (--register-public-key) excludes option -e\n");
		exit(1);
	}
	if (do_initialize && do_public_key_auth_status) {
		fprintf(stderr, "Option -S (--public-key-auth-status) excludes option -X\n");
		exit(1);
	}
	if (do_wrap_key && do_public_key_auth_status) {
		fprintf(stderr, "Option -S (--public-key-auth-status) excludes option -W\n");
		exit(1);
	}
	if (do_unwrap_key && do_public_key_auth_status) {
		fprintf(stderr, "Option -S (--public-key-auth-status) excludes option -U\n");
		exit(1);
	}
	if (do_export_key && do_public_key_auth_status) {
		fprintf(stderr, "Option -S (--public-key-auth-status) excludes option -e\n");
		exit(1);
	}
	if (do_register_public_key && do_public_key_auth_status) {
		fprintf(stderr, "Option -S (--public-key-auth-status) excludes option -g\n");
		exit(1);
	}
	if ((initopts & INIT_REPLACE_PKA_KEY) && opt_num_of_pub_keys == -1) {
		fprintf(stderr, "Option --replace-pka-keys requires option --public-key-auth\n");
		exit(1);
	}
	if ((initopts & INIT_REQ_PKA_AND_PIN) && opt_num_of_pub_keys == -1) {
		fprintf(stderr, "Option --require-pka-and-pin requires option --public-key-auth\n");
		exit(1);
	}

	memset(&ctx_param, 0, sizeof(sc_context_param_t));
	ctx_param.app_name = app_name;
	ctx_param.debug    = verbose;
	if (verbose)
		ctx_param.debug_file = stderr;

	r = sc_context_create(&ctx, &ctx_param);
	if (r != SC_SUCCESS) {
		fprintf(stderr, "Failed to establish context: %s\n", sc_strerror(r));
		exit(1);
	}

	r = util_connect_card_ex(ctx, &card, opt_reader, opt_wait, 0);
	if (r != SC_SUCCESS) {
		if (r < 0) {
			fprintf(stderr, "Failed to connect to card: %s\n", sc_strerror(r));
		}
		goto end;
	}

	r = sc_pkcs15_bind(card, NULL, &p15card);

	if (r) {
		fprintf(stderr, "PKCS#15 binding failed: %s\n", sc_strerror(r));
		if (!do_initialize) {
			goto end;
		}
	}

	if (do_initialize && initialize(card, opt_so_pin, opt_pin, opt_retry_counter, initopts, opt_bio1, opt_bio2, opt_dkek_shares, opt_key_domain, opt_num_of_pub_keys, opt_required_pub_keys, opt_label))
		goto fail;

	if (do_create_dkek_share && create_dkek_share(card, opt_filename, opt_iter, opt_password, opt_password_shares_threshold, opt_password_shares_total))
		goto fail;

	if (do_create_dkek_key_domain && create_dkek_key_domain(card, opt_pin, opt_key_domain, opt_dkek_shares))
		goto fail;

	if (do_import_dkek_share && import_dkek_share(card, opt_pin, opt_key_domain, opt_filename, opt_iter, opt_password, opt_password_shares_total))
		goto fail;

	if (do_print_dkek_share && print_dkek_share(card, opt_filename, opt_iter, opt_password, opt_password_shares_total))
		goto fail;

	if (do_wrap_key && wrap_key(ctx, p15card, opt_key_reference, opt_label, opt_filename, opt_pin))
		goto fail;

	if (do_unwrap_key && unwrap_key(card, opt_key_reference, opt_filename, opt_pin, opt_force))
		goto fail;

	if (do_generate_key && generate_key(p15card, opt_pin, opt_keyspec, opt_label, opt_key_domain, opt_key_use_counter))
		goto fail;

	if (do_export_key && export_key(card, opt_key_reference, opt_filename))
		goto fail;

	if (do_register_public_key && register_public_key(ctx, card, opt_filename, opt_pin))
		goto fail;

	if (do_public_key_auth_status && public_key_auth_status(ctx, card))
		goto fail;

	if (do_clear_kek && clear_key_encryption_key(card, opt_pin, opt_key_domain))
		goto fail;

	if (do_delete_key_domain && delete_key_domain(card, opt_pin, opt_key_domain))
		goto fail;

	if (action_count == 0) {
		print_info(card);
	}

	err = 0;
	goto end;
fail:
	err = 1;
end:
	sc_pkcs15_unbind(p15card);
	sc_disconnect_card(card);
	sc_release_context(ctx);

	ERR_print_errors_fp(stderr);
	return err;
}
