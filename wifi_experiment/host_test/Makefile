M=../esp32_lan/main
faga_host: host_main.c $(M)/faga_client.c $(M)/faga_crypto.c $(M)/device_keys.h
	gcc -O2 -Wall -Wextra -I$(M) -o $@ host_main.c $(M)/faga_client.c $(M)/faga_crypto.c -lmbedcrypto -lm
