<?php
// 示例：经典 PHP 漏洞集合（仅用于演示）
$conn = mysqli_connect("localhost", "root", "root123456", "shop");

$id = $_GET['id'];
$sql = "SELECT * FROM users WHERE id = " . $id;
$res = mysqli_query($conn, $sql);

echo $_GET['name'];

system("ping -c 1 " . $_GET['host']);

include($_GET['page']);

$session = unserialize($_COOKIE['session']);

$hashed = md5($password);
?>
