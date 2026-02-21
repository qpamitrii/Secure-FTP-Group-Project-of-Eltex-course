CC = gcc
CFLAGS = -fdiagnostics-color=always -g -I./src/include
TARGET = client
LDLIBS = -lssl -lcrypto

SRCS = main.c \
       src/network/Client_Connect.c \
       src/ui/ClientUI.c \
       src/commands/Client_Dispatcher.c \
       src/network/Protocol.c\
       src/core/Client_Control.c\
       src/security/ClientTLS.c

OBJS = $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean