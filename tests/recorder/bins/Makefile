# Test targets for the recorder. Built for i386 and amd64, non-PIE, no canary.
SRC  := bof_ret pivot rop_libc fsb heap stdin_mix argv_payload alarm fork shellcode escape
CF   := -O0 -g -fno-stack-protector -no-pie -fcf-protection=none -Wno-deprecated-declarations -w
OUT  := out
# link variants of one target: PIE + exec stack (copycopy-like) and static (chk-fail-like)
VAR  := $(OUT)/stdin_mix.pie32 $(OUT)/stdin_mix.pie64 $(OUT)/stdin_mix.static32 $(OUT)/stdin_mix.static64
all: $(foreach s,$(SRC),$(OUT)/$(s).32 $(OUT)/$(s).64) $(VAR)
$(OUT)/%.pie32: %.c | $(OUT)
	gcc -m32 $(filter-out -no-pie,$(CF)) -pie -fPIE -z execstack -o $@ $<
$(OUT)/%.pie64: %.c | $(OUT)
	gcc -m64 $(filter-out -no-pie,$(CF)) -pie -fPIE -z execstack -o $@ $<
$(OUT)/%.static32: %.c | $(OUT)
	gcc -m32 $(CF) -static -o $@ $<
$(OUT)/%.static64: %.c | $(OUT)
	gcc -m64 $(CF) -static -o $@ $<
$(OUT)/%.32: %.c | $(OUT)
	gcc -m32 $(CF) $(if $(filter shellcode,$*),-z execstack) -o $@ $<
$(OUT)/%.64: %.c | $(OUT)
	gcc -m64 $(CF) $(if $(filter shellcode,$*),-z execstack) -o $@ $<
$(OUT):
	mkdir -p $(OUT)
clean:
	rm -rf $(OUT)
