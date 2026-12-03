<?php
// 由 auditor.harness 自动生成(alert_id=A-001;脚本级单元);勿手工编辑。
// === 1. mock 桩(危险调用被重定向到这里)================================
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


// === 2. 注入外部输入(脚本从超全局变量读取)=============================
$_GET['userData'] = '127.0.0.1; echo zxq-demo-marker';

// === 3. 业务脚本(整文件;sink 调用已重定向)=============================
/* 
Unsafe sample
input : get the $_GET['userData'] in an array
Flushes content of $sanitized if the filter email_filter is not applied
construction : use of sprintf via a %s with simple quote
*/



/*Copyright 2015 Bertrand STIVALET 

Permission is hereby granted, without written agreement or royalty fee, to

use, copy, modify, and distribute this software and its documentation for

any purpose, provided that the above copyright notice and the following

three paragraphs appear in all copies of this software.


IN NO EVENT SHALL AUTHORS BE LIABLE TO ANY PARTY FOR DIRECT,

INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES ARISING OUT OF THE 

USE OF THIS SOFTWARE AND ITS DOCUMENTATION, EVEN IF AUTHORS HAVE

BEEN ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.


AUTHORS SPECIFICALLY DISCLAIM ANY WARRANTIES INCLUDING, BUT NOT

LIMITED TO THE IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A

PARTICULAR PURPOSE, AND NON-INFRINGEMENT.


THE SOFTWARE IS PROVIDED ON AN "AS-IS" BASIS AND AUTHORS HAVE NO

OBLIGATION TO PROVIDE MAINTENANCE, SUPPORT, UPDATES, ENHANCEMENTS, OR

MODIFICATIONS.*/


$array = array();
$array[] = 'safe' ;
$array[] = $_GET['userData'] ;
$array[] = 'safe' ;
$tainted = $array[1] ;

if (filter_var($sanitized, FILTER_VALIDATE_EMAIL))
  $tainted = $sanitized ;
else
  $tainted = "" ;

$query = sprintf("cat '%s'", $tainted);

//flaw
$ret = __mock_system($query);


?>
<?php
// === 4. 输出捕获结果 ====================================================
$__r = ['captured' => isset($GLOBALS['CAPTURED']) ? $GLOBALS['CAPTURED'] : null,
        'payload' => '127.0.0.1; echo zxq-demo-marker', 'error' => null];
echo "@@RESULT@@" . json_encode($__r, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
