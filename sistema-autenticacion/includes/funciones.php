<?php
// includes/funciones.php
function sanitizar($input) {
    return htmlspecialchars(strip_tags(trim($input)));
}

function redirigir($url) {
    header("Location: $url");
    exit();
}

function mostrarError($mensaje) {
    return '<div class="alert alert-error">' . $mensaje . '</div>';
}

function mostrarExito($mensaje) {
    return '<div class="alert alert-success">' . $mensaje . '</div>';
}
?>