/* SPDX-License-Identifier: MIT */
/* Read independently what the private scheduler accepted from the Qt client. */
#include <cups/cups.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#define SERVER "/run/qt629-cups/cups.sock"
#define QUEUE "qt629-private"

int main(int argc, char **argv)
{
    if (argc != 2 || strlen(argv[1]) > 64)
        return 2;

    http_t *server = httpConnect2(SERVER, 0, NULL, AF_UNSPEC, HTTP_ENCRYPTION_NEVER, 1, 2000, NULL);
    if (!server) {
        fputs("Cannot connect to the private CUPS scheduler\n", stderr);
        return 2;
    }
    cups_job_t *jobs = NULL;
    int count = cupsGetJobs2(server, &jobs, QUEUE, 0, CUPS_WHICHJOBS_ALL);
    int result = 2;
    if (count == 0 && cupsLastError() < IPP_STATUS_ERROR_BAD_REQUEST) {
        result = 75;
    } else if (count == 1 && jobs[0].id > 0 && jobs[0].id <= 99999 &&
               jobs[0].dest && !strcmp(jobs[0].dest, QUEUE) &&
               jobs[0].user && !strcmp(jobs[0].user, "nobody") &&
               jobs[0].title && !strcmp(jobs[0].title, argv[1]) &&
               (jobs[0].state == IPP_JSTATE_PENDING || jobs[0].state == IPP_JSTATE_HELD)) {
        printf("%d %d\n", jobs[0].id, jobs[0].state);
        result = 0;
    } else {
        fprintf(stderr, "Unexpected job inventory, queue, submitter, title or state (%d jobs)\n", count);
    }
    if (count > 0)
        cupsFreeJobs(count, jobs);
    httpClose(server);
    return result;
}
