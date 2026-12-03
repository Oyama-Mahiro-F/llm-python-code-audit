$GLOBALS['CAPTURED'] = ['sink_api' => 'system', 'calls' => []];

function __mock_system(...$args)
{
    $s = '';
    foreach ($args as $a) {
        if (is_string($a)) { $s = $a; }
    }
    if ($s === '') { $s = var_export($args, true); }
    $GLOBALS['CAPTURED']['calls'][] = ['args' => $s];
    return null;
}
