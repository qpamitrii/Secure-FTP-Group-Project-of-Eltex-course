#include "Logger.h"

static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;

void Log_Event(LogType type, const char *format, ...) 
{
    FILE *logfile = fopen(LOGS_PATH, "a");
    if (!logfile)    {
        return;
    }

    pthread_mutex_lock(&log_mutex);

    // Вставляем метку времени
    time_t t = time(NULL);
    struct tm *tm_info = localtime(&t);
    char time_buf[20];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);

    // Префикс события
    const char *type_str = "";
    switch(type)    {
        case LOG_LOGIN_SUCCESS: type_str = "LOGIN_SUCCESS"; break;
        case LOG_LOGIN_FAIL:    type_str = "LOGIN_FAIL";    break;
        case LOG_DOWNLOAD:      type_str = "DOWNLOAD";      break;
        case LOG_UPLOAD:        type_str = "UPLOAD";        break;
        case LOG_SERVER_ERROR:  type_str = "SERVER_ERROR";  break;
    }

    fprintf(logfile, "[%s] [%s] ", time_buf, type_str);

    // Форматируем сообщение
    va_list args;
    va_start(args, format);
    vfprintf(logfile, format, args);
    va_end(args);

    fprintf(logfile, "\n");

    pthread_mutex_unlock(&log_mutex);
    fclose(logfile);
}
