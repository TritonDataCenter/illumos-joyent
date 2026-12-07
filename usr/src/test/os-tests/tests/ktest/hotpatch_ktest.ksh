#!/usr/bin/ksh
#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the text of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# http://www.illumos.org/license/CDDL.
#

#
# Copyright 2026 Edgecast Cloud LLC.
#

#
# Run the hotpatch ktest suite. The fixtures carry no verification records,
# so the suite runs with records not required, and the policy is restored
# when the script exits, pass or fail. It starts only while records are
# required, so that a second hotpatch test run at the same time can't restore
# the wrong value.
#

unalias -a
set -o errexit

POLICY='hotpatch`hotpatch_require_records'

policy()
{
	print "$POLICY/U" | mdb -k | awk 'NF == 2 { v = $2 } END { print v }'
}

restore()
{
	print "$POLICY/W 1" | mdb -kw >/dev/null
	[[ $(policy) == 1 ]] || {
		print -u2 "records policy not restored"
		exit 1
	}
}

ktest load hotpatch
[[ $(policy) == 1 ]] || {
	print -u2 "records aren't required; is another hotpatch test running?"
	exit 1
}
trap restore EXIT
print "$POLICY/W 0" | mdb -kw >/dev/null
ktest run -n hotpatch::
