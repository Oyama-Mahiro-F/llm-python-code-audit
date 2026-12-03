$GLOBALS['CAPTURED'] = ['sink_api' => 'db2_exec', 'calls' => []];

function __mock_db2_exec(...$args)
{
    $s = '';
    foreach ($args as $a) {
        if (is_string($a)) { $s = $a; }
    }
    if ($s === '') { $s = var_export($args, true); }
    $GLOBALS['CAPTURED']['calls'][] = ['args' => $s];
    return null;
}
