<?php
/**
 * Unit tests for DynamicYear, with WordPress stubbed out.
 *
 *     php tests/test-dynamic-year.php
 *
 * No WordPress, no database, no composer, no test framework: the class's whole
 * job is string handling over one integer, so the five functions it calls are
 * stubbed here and the year itself is injectable. That last part is the point —
 * it lets the 1 January rollover be tested now rather than discovered then.
 *
 * Excluded from the release ZIP by .config/build-zip.sh and release.yml.
 *
 * @package BcSecurity
 */

define( 'ABSPATH', '/fake/' );
$GLOBALS['y'] = '2026';
$GLOBALS['sc'] = array();
function wp_date( $f ) { return $GLOBALS['y']; }
function esc_html( $s ) { return htmlspecialchars( $s, ENT_QUOTES, 'UTF-8' ); }
function add_shortcode( $t, $c ) { $GLOBALS['sc'][ $t ] = $c; }
function shortcode_exists( $t ) { return isset( $GLOBALS['sc'][ $t ] ); }
function add_action( $h, $c, $p = 10 ) {}
function shortcode_atts( $pairs, $atts, $tag = '' ) {
	$atts = (array) $atts; $out = array();
	foreach ( $pairs as $k => $d ) { $out[ $k ] = array_key_exists( $k, $atts ) ? $atts[ $k ] : $d; }
	return $out;
}
require dirname( __DIR__ ) . '/src/DynamicYear.php';
$d = new BcSecurity\DynamicYear();
$fail = 0;
function check( $l, $g, $w ) { global $fail; $ok = $g === $w; if ( ! $ok ) { $fail++; }
	printf( "%-34s %-6s %s\n", $l, $ok ? 'ok' : 'FAIL', $ok ? '' : "got [$g] want [$w]" ); }

check( 'bare', $d->render( array() ), '2026' );
check( 'since past', $d->render( array( 'since' => '2024' ) ), '2024 – 2026' );
check( 'since equals now', $d->render( array( 'since' => '2026' ) ), '2026' );
check( 'since future', $d->render( array( 'since' => '2030' ) ), '2026' );
check( 'since typo 20224', $d->render( array( 'since' => '20224' ) ), '2026' );
check( 'since too old', $d->render( array( 'since' => '1899' ) ), '2026' );
check( 'since junk', $d->render( array( 'since' => 'abcd' ) ), '2026' );
check( 'since empty', $d->render( array( 'since' => '' ) ), '2026' );
check( 'custom sep', $d->render( array( 'since' => '2024', 'sep' => ' - ' ) ), '2024 - 2026' );
check( 'sep escaped', $d->render( array( 'since' => '2024', 'sep' => '<b>' ) ), '2024&lt;b&gt;2026' );
check( 'string atts', $d->render( '' ), '2026' );

$GLOBALS['y'] = '2027';
check( 'rollover bare', $d->render( array() ), '2027' );
check( 'rollover range', $d->render( array( 'since' => '2024' ) ), '2024 – 2027' );

$GLOBALS['sc'] = array( 'current_year' => 'astra_handler' );
$d->add_shortcodes();
check( 'bc_year added', is_array( $GLOBALS['sc']['bc_year'] ) ? 'yes' : 'no', 'yes' );
check( 'astra alias kept', $GLOBALS['sc']['current_year'], 'astra_handler' );
check( 'free alias taken', is_array( $GLOBALS['sc']['year'] ) ? 'yes' : 'no', 'yes' );

$GLOBALS['sc'] = array();
$d->add_shortcodes();
check( 'both aliases free',
	( is_array( $GLOBALS['sc']['current_year'] ) && is_array( $GLOBALS['sc']['year'] ) ) ? 'yes' : 'no', 'yes' );

echo $fail ? "\n$fail FAILED\n" : "\nall passed\n";
exit( $fail ? 1 : 0 );
