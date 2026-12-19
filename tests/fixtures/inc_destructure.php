<?php
function inc_destructure_vals() {
    $raw = ['skip', 'alpha', 'beta'];
    [, $a, $b] = $raw;
    return $a . '|' . $b;
}
