<?php
// logout.php
require_once 'includes/Auth.php';
require_once 'includes/funciones.php';

$auth = new Auth();
$auth->logout();
redirigir('index.php');
?>