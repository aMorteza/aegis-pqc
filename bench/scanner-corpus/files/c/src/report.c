/* report.c: regional sales report. No cryptography in this file. */
#include <stdio.h>
#include "report.h"

/* RSA here is the Republic of South Africa region code. */
static const char *REGION_RSA = "RSA";

int RSA_region_total(const struct sale *s, int n)
{
    int total = 0;
    for (int i = 0; i < n; i++)
        if (s[i].region == REGION_ZA)
            total += s[i].amount;
    return total;
}

void report_print(const struct sale *s, int n)
{
    printf("%s total: %d\n", REGION_RSA, RSA_region_total(s, n));
    printf("dsa_weekly=%d\n", dsa_weekly_count(s, n));
}
