<?php

// login.php - VERSIÓN CORREGIDA
require_once 'includes/Auth.php';
require_once 'includes/funciones.php';

$auth = new Auth();

if ($auth->estaAutenticado()) {
    redirigir('perfil.php');
}

$mensaje = '';

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $usuario = trim($_POST['usuario'] ?? '');
    $password = $_POST['password'] ?? '';
    $recordar = isset($_POST['recordar']);
    
    if (empty($usuario) || empty($password)) {
        $mensaje = '<div class="alert alert-error">❌ Complete todos los campos</div>';
    } else {
        $resultado = $auth->login($usuario, $password, $recordar);
        
        if ($resultado['success']) {
            header('Location: perfil.php');
            exit;
        } else {
            $mensaje = '<div class="alert alert-error">❌ ' . $resultado['message'] . '</div>';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Iniciar Sesión</title>
    <link rel="stylesheet" href="css/estilo.css">
</head>
<body>
    <div class="container">
        <div class="form-container">
            <h2>🔐 Iniciar Sesión</h2>
            
            <?php echo $mensaje; ?>
            
            <form method="POST" action="">
                <div class="form-group">
                    <label for="usuario">Usuario o Email</label>
                    <input type="text" id="usuario" name="usuario" required 
                           value="<?php echo isset($_POST['usuario']) ? htmlspecialchars($_POST['usuario']) : ''; ?>">
                </div>
                
                <div class="form-group">
                    <label for="password">Contraseña</label>
                    <input type="password" id="password" name="password" required>
                </div>
                
                <div class="form-group checkbox">
                    <label>
                        <input type="checkbox" name="recordar"> Recordarme por 30 días
                    </label>
                </div>
                
                <button type="submit" class="btn btn-primary btn-block">Iniciar Sesión</button>
            </form>
            
            <p class="text-center">
                ¿No tienes cuenta? <a href="registro.php">Regístrate</a>
            </p>
            
            <div style="margin-top: 20px; padding: 10px; background: #f8f9fa; border-radius: 5px;">
                <strong>📌 Usuario de prueba:</strong><br>
                Usuario: admin<br>
                Contraseña: Admin123!
            </div>
        </div>
    </div>
</body>
</html>