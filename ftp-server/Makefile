CC = gcc
# Путь к OpenSSL
OPENSSL_DIR = ../../openssl

# Флаг -I./include говорит компилятору искать .h файлы в папке include
CFLAGS = -Wall -Wextra -pthread -g -I./src/include
INCLUDES = -I./src/include -I$(OPENSSL_DIR)/include
LDFLAGS = -L$(OPENSSL_DIR)
LDLIBS = -lssl -lcrypto -ldl -lpthread

# Перечисляем все .c файлы с путями к ним
SRCS = main.c \
       src/source/server_conf/Server.c \
       src/source/Users.c \
       src/source/Vfs.c \
       src/source/HandlerClient.c \
       src/source/LsServer.c \
       src/source/role/Role.c \
       src/source/role/PrintRoles.c \
       src/source/role/ChangeUsersConf.c \
       src/source/authorization/CheckAuthorization.c \
       src/source/check/CheckConf.c \
       src/source/check/CheckStr.c \
       src/source/logging/Logger.c \
       src/source/security/ServerTLS.c \
       src/source/network/Protocol.c \
       src/source/security/PasswordInteraction.c 

# Автоматически создаем список объектных файлов (.o)
OBJS = $(SRCS:.c=.o)

# Имя итогового файла
TARGET = server

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJS) $(LDFLAGS) $(LDLIBS)

# Правило для компиляции .c в .o
# Компилятор сам найдет нужные .h благодаря флагу -I./include
%.o: %.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)