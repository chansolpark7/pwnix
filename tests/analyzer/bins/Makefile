# Analyzer test targets: with and without debug info, i386 and amd64.
SRC := flow frames heapbins loops sysabi
CF  := -O0 -fno-stack-protector -no-pie -fcf-protection=none -w
OUT := out
all: $(foreach s,$(SRC),$(OUT)/$(s).32 $(OUT)/$(s).64 $(OUT)/$(s).nodbg32 $(OUT)/$(s).nodbg64) $(OUT)/frames.canary64 $(OUT)/frames.canary32
$(OUT)/%.32: %.c | $(OUT)
	gcc -m32 -g $(CF) -o $@ $<
$(OUT)/%.64: %.c | $(OUT)
	gcc -m64 -g $(CF) -o $@ $<
$(OUT)/%.nodbg32: %.c | $(OUT)
	gcc -m32 $(CF) -o $@ $<
$(OUT)/%.nodbg64: %.c | $(OUT)
	gcc -m64 $(CF) -o $@ $<
$(OUT)/%.canary64: %.c | $(OUT)
	gcc -m64 -g -O0 -fstack-protector-all -no-pie -fcf-protection=none -w -o $@ $<
$(OUT)/%.canary32: %.c | $(OUT)
	gcc -m32 -g -O0 -fstack-protector-all -no-pie -fcf-protection=none -w -o $@ $<
$(OUT):
	mkdir -p $(OUT)
clean:
	rm -rf $(OUT)
