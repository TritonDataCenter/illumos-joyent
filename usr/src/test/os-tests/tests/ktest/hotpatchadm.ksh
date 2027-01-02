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
# Drive the hotpatch_sample module through hotpatchadm(8): a patch without
# records is refused while records are required; a module without a patch is
# put back as it was; once loaded the patch can be listed, shown, disabled,
# enabled, settled and tagged; its module can't be unloaded while it is
# enabled; unload removes it; and bad arguments are refused.
#

unalias -a

PATCH=hotpatch_sample
TGT=hotpatch_ktest_tgt
ADM=${HOTPATCHADM:-/usr/sbin/hotpatchadm}
result=0

fail()
{
	print -u2 "TEST FAILED: $*"
	result=1
}

fatal()
{
	fail "$*"
	exit 1
}

modid()
{
	modinfo | awk -v m=${1:-$PATCH} '$6 == m { print $1 }'
}

# Loading a module that registers no patch fails and leaves it as it was.
no_patch()
{
	typeset before=$(modid $TGT)

	refused "loaded $TGT, which has no patch" $ADM load -p misc/ktest/$TGT
	[[ $(modid $TGT) == "$before" ]] ||
	    fail "load left $TGT loaded as '$(modid $TGT)', not '$before'"
}

state()
{
	$ADM list -Hpo name,state | awk -F: -v p=$PATCH '$1 == p { print $2 }'
}

# The command must succeed.
ok()
{
	typeset out

	out=$("$@" 2>&1) || fail "$*: expected success, got: $out"
}

# The command must fail.
refused()
{
	typeset why=$1

	shift
	"$@" >/dev/null 2>&1 && fail "$why: $* succeeded"
}

expect_state()
{
	typeset want=$1 got=$(state)

	[[ $got == "$want" ]] || fail "expected state $want, got '$got'"
}

#
# The sample has no verification records, so it is refused while records are
# required. The rest of the test runs with them not required, and the policy
# is restored when the script exits, pass or fail. It starts only while
# records are required, so that a second hotpatch test run at the same time
# can't restore the wrong value.
#
POLICY='hotpatch`hotpatch_require_records'

policy()
{
	print "$POLICY/U" | mdb -k | awk 'NF == 2 { v = $2 } END { print v }'
}

restore_policy()
{
	[[ -n $changed ]] || return 0
	print "$POLICY/W 1" | mdb -kw >/dev/null
	[[ $(policy) == 1 ]] || fail "records policy not restored"
	changed=
}

cleanup()
{
	typeset id=$(modid)

	if [[ -n $id ]]; then
		$ADM disable $PATCH >/dev/null 2>&1
		modunload -i $id
	fi
	restore_policy
}

if [[ -n $(modid) ]]; then
	print -u2 "$PATCH is already loaded"
	exit 1
fi

trap cleanup EXIT

ok $ADM list
[[ $(policy) == 1 ]] ||
    fatal "records aren't required; is another hotpatch test running?"
err=$($ADM load -p misc/ktest/$PATCH 2>&1) &&
    fail "loaded a patch without records"
[[ $err == *"was refused"* ]] ||
    fail "patch without records refused for another reason: $err"
[[ -z $(modid) ]] || fatal "patch without records left loaded"
changed=1
print "$POLICY/W 0" | mdb -kw >/dev/null

no_patch
refused "loaded a missing file" $ADM load /nonexistent/$PATCH
got=$($ADM load -p misc/ktest/$PATCH) || fatal "load $PATCH failed"
[[ $got == "$PATCH" ]] || fail "load printed '$got', not $PATCH"
expect_state enabled
got=$($ADM load -p misc/ktest/$PATCH) || fail "loading $PATCH again failed"
[[ $got == "$PATCH" ]] || fail "loading again printed '$got', not $PATCH"
no_patch

got=$($ADM list -Hpo name,funcs | grep "^$PATCH:")
[[ $got == "$PATCH:1" ]] || fail "list -p: expected $PATCH:1, got '$got'"
refused "list -p without -o" $ADM list -p
refused "list with an unknown field" $ADM list -o bogus

refused "unloaded while enabled" modunload -i $(modid)

ok $ADM disable $PATCH
expect_state disabled
ok $ADM disable $PATCH

ok $ADM enable $PATCH
expect_state enabled

ok $ADM disable -f $PATCH
expect_state disabled
refused "enable accepted -f" $ADM enable -f $PATCH
ok $ADM enable $PATCH

$ADM show $PATCH | grep -q 'hptgt_value (.* bytes) idle' ||
    fail "show doesn't list hptgt_value as an idle function"
ok $ADM settle $PATCH
ok $ADM tag $PATCH sha256:0123abcd
$ADM show $PATCH | grep -q 'installed as: sha256:0123abcd' ||
    fail "show doesn't have the tag"
refused "accepted a bad tag" $ADM tag $PATCH "$(printf 'bad\001tag')"
refused "showed a missing patch" $ADM show nonexistent_patch
refused "settled a missing patch" $ADM settle nonexistent_patch
refused "enabled a missing patch" $ADM enable nonexistent_patch
refused "accepted a bad subcommand" $ADM bogus
refused "unloaded a missing patch" $ADM unload nonexistent_patch

ok $ADM unload $PATCH
[[ -z $(modid) ]] || fail "$PATCH still loaded after unload"
got=$(state)
[[ -z $got ]] || fail "patch still listed after unload, as '$got'"

restore_policy
trap - EXIT
(( result == 0 )) && print "TEST PASSED: $(basename $0)"
exit $result
