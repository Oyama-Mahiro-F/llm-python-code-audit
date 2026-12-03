<?php
// 由 auditor.harness 自动生成(alert_id=A-001;脚本级单元);勿手工编辑。
// === 1. mock 桩(危险调用被重定向到这里)================================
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


// === 2. 注入外部输入(脚本从超全局变量读取)=============================
$_GET['userData'] = 'zxq-demo-marker';

// === 3. 业务脚本(整文件;sink 调用已重定向)=============================
<!--
# Sample information

Patterns:
- Source: filter_input_array_prm__<c>(INPUT_GET)_<array>(<ae_k>(<s>(t),<c>(FILTER_SANITIZE_NUMBER_INT))) ==> Filters:[letters, specials]
- Sanitization: sha1_prm__<false>() ==> Filters:[nums, letters, specials]
- Filters complete: Filters:[nums, letters, specials]
- Dataflow: assignment
- Context: sql_apostrophe
- Sink: db2_exec_prm__<$>(db)

State:
- State: Good
- Exploitable: Not found


# Exploit description

-->
<?php
# Init
$dsn = "DATABASE=myDB;HOSTNAME=ibm_db2;PORT=50000;PROTOCOL=TCPIP;UID=db2inst1;PWD=ibm_db2_pw;";
$db = db2_connect($dsn, "", "");


# Sample
$tainted = filter_input_array(INPUT_GET, ["t" => FILTER_SANITIZE_NUMBER_INT]);
$tainted = $tainted["t"];
$sanitized = sha1($tainted, false);
$dataflow = $sanitized;
$context = (("SELECT * FROM users WHERE password ='" . $dataflow) . "';");
$stmt = __mock_db2_exec($db, $context);
if($stmt == false)
{
  die(db2_stmt_errormsg());
}
while(($row = db2_fetch_array($stmt)))
{
  echo(htmlentities(print_r($row, true)));
}

?>
<?php
// === 4. 输出捕获结果 ====================================================
$__r = ['captured' => isset($GLOBALS['CAPTURED']) ? $GLOBALS['CAPTURED'] : null,
        'payload' => 'zxq-demo-marker', 'error' => null];
echo "@@RESULT@@" . json_encode($__r, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
