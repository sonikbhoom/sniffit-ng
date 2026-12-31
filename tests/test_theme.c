#include "sniffit_ng/theme.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    size_t count = 0U;

    for (const struct sn_theme *theme; (theme = sn_theme_at(count)) != NULL; ++count) {
        assert(sn_theme_find(theme->name) == theme);
        assert(strstr(SN_THEME_NAMES, theme->name) != NULL);
        /* A coloured theme paints every role, so it looks the same on any terminal. */
        for (int role = 0; count > 0U && role < SN_ROLE_COUNT; ++role) {
            const struct sn_theme_style *style = &theme->styles[role];

            assert(style->fg >= 0 && style->bg >= 0);
            assert(style->fg8 >= 0 && style->fg8 < 8 && style->bg8 >= 0 && style->bg8 < 8);
        }
    }
    assert(count == 4U);
    assert(strcmp(sn_theme_at(0U)->name, "simple") == 0);
    assert(sn_theme_at(0U)->styles[SN_ROLE_TEXT].fg == -1);
    assert(sn_theme_find("none") == NULL && sn_theme_find(NULL) == NULL);
    puts("theme tests passed");
    return 0;
}
