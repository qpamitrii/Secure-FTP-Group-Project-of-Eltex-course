# Secure FTP

## Инструкция по сборке

## Сервер

cd ftp-server  
make  
./client  
make clean  

## Клиент

cd client  
make  
./client  
make clean  

## ВАЖНО!

Перед запуском необходимо убедиться в наличии OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024).

Более подробно о работе клиента написано в README в папке client. 
Соответственно, о работе сервера написано в README ftp-server.