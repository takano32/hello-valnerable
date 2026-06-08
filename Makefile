CC = cc
CFLAGS = -Wall

TARGET = hello

# 検証用: 各種緩和策を外した「脆弱バイナリ」
#   -fno-stack-protector : スタックカナリア無効
#   -no-pie              : 位置独立を無効化(アドレス固定)
#   -z execstack         : 実行可能スタック(NX 無効)
#   -O0 -g               : 最適化なし・デバッグ情報あり
VULN = hello_vuln
VULN_CFLAGS = -fno-stack-protector -no-pie -z execstack -O0 -g

all: $(TARGET)

$(TARGET): hello.c
	$(CC) $(CFLAGS) -o $@ $<

$(VULN): hello.c
	$(CC) $(VULN_CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET) $(VULN)

.PHONY: all clean
