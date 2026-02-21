#include "src/include/Client_Control.h"
#include "src/include/ClientTLS.h"

int
main (void)
{
    Client_Init ();
    Client_TLS_Init();
    Client_Run ();
    Client_Shutdown ();

    return 0;
}