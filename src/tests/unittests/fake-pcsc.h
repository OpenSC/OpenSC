/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * fake-pcsc.h: Control interface of the PC/SC library simulating one reader
 */
#ifndef FAKE_PCSC_H
#define FAKE_PCSC_H

/* The number of status queries after which the caller is considered to be stuck in an endless loop */
#define FAKE_PCSC_MAX_QUERIES 1000

typedef struct {
	/* Return to the initial state with an attached and empty reader */
	void (*reset)(void);
	/* Insert a card with the given token label (at most 32 characters) */
	void (*insert_card)(const char *label);
	void (*remove_card)(void);
	/* Detach the reader and attach it again. This removes the card and invalidates all card handles. */
	void (*replug_reader)(void);
	/* The number of status queries since the last of the calls above */
	unsigned int (*queries)(void);
} fake_pcsc_control_t;

/* The type of the only additional symbol exported by the library, "fake_pcsc_get_control" */
typedef const fake_pcsc_control_t *(*fake_pcsc_get_control_t)(void);

#endif /* FAKE_PCSC_H */
