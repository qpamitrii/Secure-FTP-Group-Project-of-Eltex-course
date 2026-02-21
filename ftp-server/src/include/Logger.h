#include <time.h>
#include <stdarg.h>
#include "Header.h"

#define LOGS_PATH "logs/server.log"

void Log_Event(LogType type, const char *format, ...);