<?php
// 演示用：典型 PHP 业务代码中的注入与文件风险
$conn = mysqli_connect("127.0.0.1", "root", "php@2024", "portal");

$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM news WHERE id=" . $_GET['id']);

$msg = $_GET['msg'];
echo $_GET['msg'];

$dir = $_GET['dir'];
system("ls -l " . $dir);

$page = $_GET['page'];
include($page . ".php");

$session = unserialize($_COOKIE['session']);

move_uploaded_file($_FILES['avatar']['tmp_name'], "uploads/" . $_FILES['avatar']['name']);

$pwd_hash = md5($_POST['password']);

$fp = fopen($_GET['log'], "r");
?>
