<?php
// index.php - Versión ultra simple
require_once 'includes/Auth.php';
require_once 'includes/funciones.php';

$auth = new Auth();

if ($auth->estaAutenticado()) {
    redirigir('perfil.php');
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sistema de Autenticación</title>
    <link rel="stylesheet" href="css/estilo.css">
</head>
<body>
    <div class="container">
        <div class="hero">
            <h1>🔐 Sistema de Autenticación</h1>
            <p style="font-size: 1.3em; margin-bottom: 40px;">
                
            </p>
            
            <div style="display: flex; flex-direction: column; align-items: center; gap: 20px;">
                <a href="registro.php" class="btn btn-secondary" 
                   style="font-size: 1.4em; padding: 15px 50px;">
                    👤 REGISTRATE AQUÍ
                </a>
                
                <p style="color: white; margin-top: 20px;">
                    ¿Ya estás registrado? 
                    <a href="login.php" style="color: white; font-weight: bold;">Inicia sesión</a>
                </p>
                
    
            </div>
        </div>
    </div>
</body>
</html>