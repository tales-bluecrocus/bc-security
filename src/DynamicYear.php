<?php
/**
 * Dynamic copyright year — a shortcode for footer copyright lines.
 *
 * Not a security feature. It lives here because this is the only plugin already
 * installed and auto-updating on every site we manage, and the thing it fixes is
 * spread across nearly all of them: an internal audit read every footer and then
 * the source behind it, and found that only a handful generated the year. The
 * rest held a year somebody had typed, so a site was either already showing a
 * past year or was one 1 January away from it.
 *
 * Shipping it as a separate plugin would mean a rollout to every site; shipping
 * it here means they all have the shortcode within 12 hours of the release.
 *
 * @package BcSecurity
 */

namespace BcSecurity;

class DynamicYear {

	/**
	 * Alternative spellings registered when nothing else has claimed them.
	 *
	 * Three are already in the wild across the client sites: [current_year]
	 * (Astra's footer bar provides it, and a WPCode snippet reimplements it for
	 * ACF fields), [year] (an Elementor text widget), and {year} (a token in a
	 * custom theme, which is not a shortcode and is left alone). Registering the
	 * first two means a footer already written against them keeps working.
	 *
	 * @var array
	 */
	const ALIASES = array( 'current_year', 'year' );

	/**
	 * Earliest year accepted for the `since` attribute.
	 *
	 * Older than this is a typo, not a founding date.
	 *
	 * @var int
	 */
	const EARLIEST_SINCE = 1990;

	/**
	 * Register the shortcode and its aliases.
	 *
	 * On init at priority 99, after themes and plugins have registered theirs, so
	 * that shortcode_exists() below sees the real picture rather than an empty
	 * table.
	 */
	public function register(): void {
		add_action( 'init', array( $this, 'add_shortcodes' ), 99 );
	}

	/**
	 * Add [bc_year], plus each alias that is still free.
	 *
	 * add_shortcode() replaces an existing tag silently, so an unguarded alias
	 * would overwrite a theme's own shortcode — breaking a footer while fixing
	 * it. Astra registers [current_year] itself, so this is not hypothetical.
	 */
	public function add_shortcodes(): void {
		add_shortcode( 'bc_year', array( $this, 'render' ) );

		foreach ( self::ALIASES as $alias ) {
			if ( ! shortcode_exists( $alias ) ) {
				add_shortcode( $alias, array( $this, 'render' ) );
			}
		}
	}

	/**
	 * The current year, optionally as a range from the year the site went up.
	 *
	 * [bc_year]                        -> 2026
	 * [bc_year since="2024"]           -> 2024 – 2026
	 * [bc_year since="2024" sep=" - "] -> 2024 - 2026
	 *
	 * The year comes from wp_date(), not date(). A server running PHP in UTC rolls
	 * date('Y') over at 19:00 on 31 December for a client in New York — the footer
	 * would read 2027 while it is still 2026 where the business is. wp_date() uses
	 * the site's own timezone, which is the one the client and their visitors
	 * share.
	 *
	 * `since` is ignored unless it is a plausible year in the past: a typo must
	 * not print "20224 – 2026" into a footer across every client site, and a
	 * range that ends before it starts is worse than no range at all.
	 *
	 * @param array|string $atts Shortcode attributes.
	 * @return string Escaped text, safe inside any rich-text field.
	 */
	public function render( $atts = array() ): string {
		$atts = shortcode_atts(
			array(
				'since' => '',
				'sep'   => ' – ',
			),
			$atts,
			'bc_year'
		);

		$now   = (int) wp_date( 'Y' );
		$since = (int) preg_replace( '/[^0-9]/', '', (string) $atts['since'] );

		if ( $since >= self::EARLIEST_SINCE && $since < $now ) {
			return esc_html( $since . $atts['sep'] . $now );
		}

		return esc_html( (string) $now );
	}
}
