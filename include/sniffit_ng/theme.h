/* Screens ask for a role; only the theme decides how that role looks. */
#ifndef SNIFFIT_NG_THEME_H
#define SNIFFIT_NG_THEME_H

#include <curses.h>
#include <stdbool.h>
#include <stddef.h>

#define SN_THEME_NAMES "simple, cool, neo, unicorn"

enum sn_theme_role {
    SN_ROLE_TEXT,
    SN_ROLE_TITLE,
    SN_ROLE_TITLE_LOCAL,
    SN_ROLE_HEADER,
    SN_ROLE_HEADING,
    SN_ROLE_RULE,
    SN_ROLE_SELECTED,
    SN_ROLE_FOOTER,
    SN_ROLE_MUTED,
    SN_ROLE_PRIORITY,
    SN_ROLE_LOCAL,
    SN_ROLE_HOST_LOCAL,
    SN_ROLE_BASELINE,
    SN_ROLE_SCANNER,
    SN_ROLE_ENABLED,
    SN_ROLE_DISABLED,
    SN_ROLE_COUNT
};

/* Colour -1 is the terminal default; fg8 and bg8 serve 8-colour terminals. */
struct sn_theme_style {
    short fg;
    short bg;
    short fg8;
    short bg8;
    attr_t attributes;
};

struct sn_theme {
    const char *name;
    bool block_borders;
    bool full_width_bars;
    struct sn_theme_style styles[SN_ROLE_COUNT];
};

/* Returns NULL for an unknown name. */
const struct sn_theme *sn_theme_find(const char *name);
/* Returns NULL past the last theme. */
const struct sn_theme *sn_theme_at(size_t index);
/* NULL selects the default theme. */
void sn_theme_select(const struct sn_theme *theme);

/* Call after initscr or newterm; returns false when colours are unavailable. */
bool sn_theme_start(void);
attr_t sn_theme_attr(enum sn_theme_role role);
void sn_theme_background(WINDOW *window);
void sn_theme_rule(WINDOW *window, int row, int column, int width);
void sn_theme_box(WINDOW *window);
/* Finishes the current line, extending the bar when the theme uses full-width bars. */
void sn_theme_end_line(WINDOW *window, attr_t attributes);

#endif
