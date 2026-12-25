/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * fake-pcsc.c: PC/SC library simulating one reader and a minimal PKCS#15 card
 *
 * It is loaded by the PC/SC reader driver instead of the system one with the
 * provider_library configuration option. This allows testing removals of cards
 * and readers without any hardware or running service. It mimics the behavior
 * of pcsc-lite:
 *
 *  - the upper 16 bits of the reader state count the insertions and removals
 *  - SCardGetStatusChange() returns SCARD_E_TIMEOUT when nothing changed
 *  - removing a card does not invalidate the handle, but it can be only disconnected
 *  - detaching the reader invalidates the handle so even disconnecting fails
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "fake-pcsc.h"

/* The PC/SC framework in macOS has a different API */
#ifndef __APPLE__

#include <stdio.h>
#include <string.h>

#include "libopensc/internal-winscard.h"

#define READER_NAME "Fake reader"
#define MAX_HANDLES 64
#define MAX_LABEL   32

const fake_pcsc_control_t *fake_pcsc_get_control(void);

enum handle_state {
	HANDLE_INVALID = 0,
	HANDLE_CONNECTED,
	HANDLE_CARD_REMOVED,
};

static const unsigned char card_atr[] = {0x3B, 0x80, 0x80, 0x01, 0x01};

static enum handle_state handles[MAX_HANDLES];
static int card_present;
static unsigned int event_counter;
static unsigned int query_count;

/* The simulated card */
static unsigned int selected_file;
static unsigned char token_info[64];
static size_t token_info_len;
/* One data object directory file, ... */
static const unsigned char odf[] = {
		0xA7, 0x0A, 0x30, 0x08, 0x04, 0x06, 0x3F, 0x00, 0x50, 0x15, 0x44, 0x07};
/* ... which is empty */
static const unsigned char dodf[] = {0x00, 0x00, 0x00, 0x00};

static void
invalidate_handles(enum handle_state new_state)
{
	for (size_t i = 0; i < MAX_HANDLES; i++) {
		if (handles[i] == HANDLE_CONNECTED || new_state == HANDLE_INVALID)
			handles[i] = new_state;
	}
}

static void
control_remove_card(void)
{
	if (card_present)
		event_counter++;
	card_present = 0;
	invalidate_handles(HANDLE_CARD_REMOVED);
	query_count = 0;
}

static void
control_insert_card(const char *label)
{
	size_t label_len = strlen(label);
	unsigned char *p = token_info;

	if (label_len > MAX_LABEL)
		label_len = MAX_LABEL;
	control_remove_card();

	/* TokenInfo ::= SEQUENCE { version, serialNumber, label, tokenflags } */
	*p++ = 0x30;
	*p++ = (unsigned char)(3 + 3 + 2 + label_len + 4);
	memcpy(p, "\x02\x01\x00\x04\x01\x01\x80", 7);
	p += 7;
	*p++ = (unsigned char)label_len;
	memcpy(p, label, label_len);
	p += label_len;
	memcpy(p, "\x03\x02\x04\x10", 4);
	p += 4;
	token_info_len = p - token_info;

	selected_file = 0x3F00;
	card_present = 1;
	event_counter++;
}

static void
control_replug_reader(void)
{
	card_present = 0;
	event_counter = 0;
	invalidate_handles(HANDLE_INVALID);
	query_count = 0;
}

static unsigned int
control_queries(void)
{
	return query_count;
}

const fake_pcsc_control_t *
fake_pcsc_get_control(void)
{
	static const fake_pcsc_control_t control = {
			.reset = control_replug_reader,
			.insert_card = control_insert_card,
			.remove_card = control_remove_card,
			.replug_reader = control_replug_reader,
			.queries = control_queries,
	};
	return &control;
}

/* Returns the state of the reader without SCARD_STATE_CHANGED */
static DWORD
reader_state(void)
{
	DWORD state = (DWORD)event_counter << 16;

	if (!card_present)
		return state | SCARD_STATE_EMPTY;

	state |= SCARD_STATE_PRESENT;
	for (size_t i = 0; i < MAX_HANDLES; i++) {
		if (handles[i] == HANDLE_CONNECTED)
			state |= SCARD_STATE_INUSE;
	}
	return state;
}

static LONG
check_handle(SCARDHANDLE handle)
{
	if (handle <= 0 || handle >= MAX_HANDLES || handles[handle] == HANDLE_INVALID)
		return (LONG)SCARD_E_INVALID_HANDLE;
	if (handles[handle] == HANDLE_CARD_REMOVED)
		return (LONG)SCARD_W_REMOVED_CARD;
	return SCARD_S_SUCCESS;
}

LONG
SCardEstablishContext(DWORD scope, LPCVOID reserved1, LPCVOID reserved2, LPSCARDCONTEXT context)
{
	*context = 1;
	return SCARD_S_SUCCESS;
}

LONG
SCardReleaseContext(SCARDCONTEXT context)
{
	return SCARD_S_SUCCESS;
}

LONG
SCardCancel(SCARDCONTEXT context)
{
	return SCARD_S_SUCCESS;
}

LONG
SCardListReaders(SCARDCONTEXT context, LPCSTR groups, LPSTR readers, LPDWORD readers_len)
{
	static const char list[] = READER_NAME "\0"; /* double zero-terminated */

	if (readers != NULL) {
		if (*readers_len < sizeof(list))
			return (LONG)SCARD_E_INSUFFICIENT_BUFFER;
		memcpy(readers, list, sizeof(list));
	}
	*readers_len = sizeof(list);
	return SCARD_S_SUCCESS;
}

LONG
SCardGetStatusChange(SCARDCONTEXT context, DWORD timeout, SCARD_READERSTATE *states, DWORD count)
{
	LONG rv = (LONG)SCARD_E_TIMEOUT;

	/* Get the caller out of an endless loop so the test can fail instead of hanging */
	if (++query_count > FAKE_PCSC_MAX_QUERIES)
		return (LONG)SCARD_E_SERVICE_STOPPED;

	for (DWORD i = 0; i < count; i++) {
		DWORD state = 0;

		if (strcmp(states[i].szReader, READER_NAME) == 0) {
			state = reader_state();
			states[i].cbAtr = 0;
			if (card_present) {
				memcpy(states[i].rgbAtr, card_atr, sizeof(card_atr));
				states[i].cbAtr = sizeof(card_atr);
			}
			if ((states[i].dwCurrentState & ~(DWORD)SCARD_STATE_CHANGED) != state) {
				state |= SCARD_STATE_CHANGED;
				rv = SCARD_S_SUCCESS;
			}
		}
		states[i].dwEventState = state;
	}
	/* Nothing can happen while waiting so there is no need to respect the timeout */
	return rv;
}

LONG
SCardConnect(SCARDCONTEXT context, LPCSTR reader, DWORD share_mode, DWORD protocols,
		LPSCARDHANDLE handle, LPDWORD active_protocol)
{
	if (strcmp(reader, READER_NAME) != 0)
		return (LONG)SCARD_E_UNKNOWN_READER;
	if (!card_present && share_mode != SCARD_SHARE_DIRECT)
		return (LONG)SCARD_E_NO_SMARTCARD;

	/* Zero is not a valid handle */
	for (SCARDHANDLE i = 1; i < MAX_HANDLES; i++) {
		if (handles[i] == HANDLE_INVALID) {
			handles[i] = HANDLE_CONNECTED;
			*handle = i;
			*active_protocol = SCARD_PROTOCOL_T1;
			return SCARD_S_SUCCESS;
		}
	}
	return (LONG)SCARD_E_READER_UNAVAILABLE;
}

LONG
SCardReconnect(SCARDHANDLE handle, DWORD share_mode, DWORD protocols, DWORD initialization,
		LPDWORD active_protocol)
{
	*active_protocol = SCARD_PROTOCOL_T1;
	return check_handle(handle);
}

LONG
SCardDisconnect(SCARDHANDLE handle, DWORD disposition)
{
	if (check_handle(handle) == (LONG)SCARD_E_INVALID_HANDLE)
		return (LONG)SCARD_E_INVALID_HANDLE;
	handles[handle] = HANDLE_INVALID;
	return SCARD_S_SUCCESS;
}

LONG
SCardBeginTransaction(SCARDHANDLE handle)
{
	return check_handle(handle);
}

LONG
SCardEndTransaction(SCARDHANDLE handle, DWORD disposition)
{
	return check_handle(handle);
}

LONG
SCardStatus(SCARDHANDLE handle, LPSTR reader, LPDWORD reader_len, LPDWORD state, LPDWORD protocol,
		LPBYTE atr, LPDWORD atr_len)
{
	return check_handle(handle);
}

LONG
SCardGetAttrib(SCARDHANDLE handle, DWORD id, LPBYTE attr, LPDWORD attr_len)
{
	return (LONG)SCARD_E_NOT_TRANSACTED;
}

LONG
SCardControl(SCARDHANDLE handle, DWORD code, LPCVOID in, DWORD in_len, LPVOID out, DWORD out_len,
		LPDWORD returned)
{
	/* The reader does not have any special features */
	*returned = 0;
	return SCARD_S_SUCCESS;
}

static const unsigned char *
get_file(unsigned int id, size_t *len)
{
	switch (id) {
	case 0x5031:
		*len = sizeof(odf);
		return odf;
	case 0x5032:
		*len = token_info_len;
		return token_info;
	case 0x4407:
		*len = sizeof(dodf);
		return dodf;
	default:
		return NULL;
	}
}

LONG
SCardTransmit(SCARDHANDLE handle, const SCARD_IO_REQUEST *send_pci, LPCBYTE in, DWORD in_len,
		SCARD_IO_REQUEST *recv_pci, LPBYTE out, LPDWORD out_len)
{
	unsigned char resp[256 + 2];
	const unsigned char *data;
	size_t resp_len = 0, len = 0;
	unsigned int sw = 0x6D00;
	LONG rv = check_handle(handle);

	if (rv != SCARD_S_SUCCESS)
		return rv;

	if (in_len < 4) {
		sw = 0x6700;
	} else if (in[1] == 0xA4) {
		/* SELECT by file ID or path */
		sw = 0x6A82;
		if (in[2] != 0x04 && in_len >= 7 && in[4] >= 2 && in_len >= 5 + (DWORD)in[4]) {
			unsigned int id = in[5 + in[4] - 2] << 8 | in[5 + in[4] - 1];

			data = get_file(id, &len);
			if (data != NULL || id == 0x3F00 || id == 0x5015) {
				unsigned char fci[] = {0x6F, 0x0B,
						0x80, 0x02, 0x00, (unsigned char)len,
						0x82, 0x01, data != NULL ? 0x01 : 0x38,
						0x83, 0x02, id >> 8, id & 0xFF};

				memcpy(resp, fci, sizeof(fci));
				resp_len = sizeof(fci);
				selected_file = id;
				sw = 0x9000;
			}
		}
	} else if (in[1] == 0xB0) {
		/* READ BINARY */
		size_t offset = in[2] << 8 | in[3];

		sw = 0x6B00;
		data = get_file(selected_file, &len);
		if (data != NULL && offset <= len) {
			resp_len = in_len > 4 && in[4] != 0 ? in[4] : 256;
			if (resp_len > len - offset)
				resp_len = len - offset;
			memcpy(resp, data + offset, resp_len);
			sw = 0x9000;
		}
	}
	resp[resp_len++] = sw >> 8;
	resp[resp_len++] = sw & 0xFF;

	if (*out_len < resp_len)
		return (LONG)SCARD_E_INSUFFICIENT_BUFFER;
	memcpy(out, resp, resp_len);
	*out_len = (DWORD)resp_len;
	return SCARD_S_SUCCESS;
}

#endif /* __APPLE__ */
