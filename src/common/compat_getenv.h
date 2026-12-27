/*
 * compat_getenv.h: getenv() ignored in processes running with elevated privileges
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

#ifndef COMPAT_GETENV_H
#define COMPAT_GETENV_H

#include <stdlib.h>
#ifndef _WIN32
#include <unistd.h>
#endif

/* Like getenv(), but returns NULL in set-user-ID and set-group-ID programs,
 * where the environment is controlled by a less privileged user. */
static inline char *
sc_secure_getenv(const char *name)
{
#ifndef _WIN32
	if (getuid() != geteuid() || getgid() != getegid()) {
		return NULL;
	}
#endif
	return getenv(name);
}

#endif /* COMPAT_GETENV_H */
