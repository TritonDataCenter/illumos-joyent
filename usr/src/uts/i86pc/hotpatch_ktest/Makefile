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

UTSBASE	= ../..

MODULE		= hotpatch_ktest
OBJECTS		= $(HOTPATCH_KTEST_OBJS:%=$(OBJS_DIR)/%) $(OBJS_DIR)/hpk_records.o
ROOTMODULE	= $(USR_KTEST_DIR)/$(MODULE)

#
# Verification records for the ktest targets, made from the built target
# module with hp-records. The build environment has no Rust toolchain, so
# hp-records is built beforehand; see hotpatch-tools/recgen/README.md.
#
HP_RECORDS	= $(SRC)/../../hotpatch-tools/recgen/target/release/hp-records
HPK_TGT		= ../hotpatch_ktest_tgt/$(OBJS_DIR)/hotpatch_ktest_tgt
HPK_RECORDED	= hptgt_value hptgt_block

include $(UTSBASE)/i86pc/Makefile.i86pc

ALL_TARGET	= $(BINARY)
INSTALL_TARGET	= $(BINARY) $(ROOTMODULE)

LDFLAGS		+= -N drv/ktest -N drv/hotpatch -N misc/ktest/hotpatch_ktest_tgt

.KEEP_STATE:

def:		$(DEF_DEPS)

all:		$(ALL_DEPS)

clean:		$(CLEAN_DEPS)

clobber:	$(CLOBBER_DEPS)

install:	$(INSTALL_DEPS)

#
# The target module must be built before records can be made from it; the
# parent Makefile orders the two, and this covers building here alone.
#
$(HPK_TGT): FRC
	@mkdir -p ../hotpatch_ktest_tgt/$(OBJS_DIR)
	@cd ../hotpatch_ktest_tgt; pwd; $(MAKE) $(OBJS_DIR)/hotpatch_ktest_tgt

$(OBJS_DIR)/hpk_records.c: $(HPK_TGT) $(HP_RECORDS)
	$(HP_RECORDS) -f $(HPK_TGT) -m misc/ktest/hotpatch_ktest_tgt -p hpk \
	    -o $@ $(HPK_RECORDED)

$(OBJS_DIR)/hpk_records.o: $(OBJS_DIR)/hpk_records.c
	$(COMPILE.c) -o $@ $(OBJS_DIR)/hpk_records.c
	$(CTFCONVERT_O)

include $(UTSBASE)/i86pc/Makefile.targ
