<?php
// registro.php - CORREGIDO
require_once 'includes/Auth.php';
require_once 'includes/funciones.php';

$auth = new Auth();
$mensaje = '';

// Si ya está logueado, redirigir al perfil
if ($auth->estaAutenticado()) {
    redirigir('perfil.php');
}

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $nombre_usuario = sanitizar($_POST['nombre_usuario']);
    $email = sanitizar($_POST['email']);
    $password = $_POST['password'];
    $confirm_password = $_POST['confirm_password'];
    
    // 🔴 CORREGIDO: Tomar el valor REAL del radio button
    $es_admin = isset($_POST['es_admin']) ? (int)$_POST['es_admin'] : 0;
    
    // Validaciones
    $errores = [];
    
    if (strlen($nombre_usuario) < 3) {
        $errores[] = "El nombre de usuario debe tener al menos 3 caracteres";
    }
    
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errores[] = "Email no válido";
    }
    
    if (strlen($password) < 6) {
        $errores[] = "La contraseña debe tener al menos 6 caracteres";
    }
    
    if ($password !== $confirm_password) {
        $errores[] = "Las contraseñas no coinciden";
    }
    
    if (empty($errores)) {
        try {
            $db = new Database();
            $conn = $db->getConnection();
            
            // Verificar si usuario o email ya existen
            $query = "SELECT id FROM usuarios WHERE nombre_usuario = :usuario OR email = :email";
            $stmt = $conn->prepare($query);
            $stmt->bindParam(':usuario', $nombre_usuario);
            $stmt->bindParam(':email', $email);
            $stmt->execute();
            
            if ($stmt->rowCount() > 0) {
                $mensaje = mostrarError("❌ El usuario o email ya está registrado");
            } else {
                // Hash de la contraseña
                $password_hash = password_hash($password, PASSWORD_DEFAULT);
                
                // Insertar usuario con el rol seleccionado
                $query = "INSERT INTO usuarios (nombre_usuario, email, password, es_admin) 
                          VALUES (:usuario, :email, :password, :es_admin)";
                $stmt = $conn->prepare($query);
                $stmt->bindParam(':usuario', $nombre_usuario);
                $stmt->bindParam(':email', $email);
                $stmt->bindParam(':password', $password_hash);
                $stmt->bindParam(':es_admin', $es_admin);
                
                if ($stmt->execute()) {
                    $rol = $es_admin == 1 ? "👑 ADMINISTRADOR" : "👤 USUARIO NORMAL";
                    $mensaje = mostrarExito("✅ ¡Registro exitoso! Has sido registrado como: <strong>$rol</strong>");
                    
                    // Mostrar mensaje y redirigir
                    echo '<script>
                        setTimeout(function() {
                            window.location.href = "login.php";
                        }, 3000);
                    </script>';
                } else {
                    $mensaje = mostrarError("❌ Error al registrar");
                }
            }
        } catch(PDOException $e) {
            $mensaje = mostrarError("❌ Error: " . $e->getMessage());
        }
    } else {
        foreach ($errores as $error) {
            $mensaje .= mostrarError($error);
        }
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Registro de Usuario</title>
    <link rel="stylesheet" href="css/estilo.css">
    <style>
        .role-selector {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 25px;
            color: white;
        }
        
        .role-option {
            background: white;
            padding: 15px;
            border-radius: 8px;
            margin-top: 15px;
            display: flex;
            gap: 20px;
        }
        
        .role-card {
            flex: 1;
            border: 2px solid #e2e8f0;
            border-radius: 8px;
            padding: 15px;
            cursor: pointer;
            transition: all 0.3s;
            text-align: center;
        }
        
        .role-card:hover {
            border-color: #667eea;
            background: #f7fafc;
        }
        
        .role-card.selected {
            border-color: #667eea;
            background: #ebf4ff;
        }
        
        .role-icon {
            font-size: 2em;
            margin-bottom: 10px;
        }
        
        .role-title {
            font-size: 1.1em;
            font-weight: bold;
            margin-bottom: 5px;
        }
        
        .role-desc {
            font-size: 0.85em;
            color: #718096;
        }
        
        .admin-card .role-title {
            color: #ffc107;
        }
        
        .user-card .role-title {
            color: #48bb78;
        }
        
        .radio-input {
            display: none;
        }
        
        .badge-admin {
            background: #ffc107;
            color: #000;
            padding: 3px 10px;
            border-radius: 15px;
            font-size: 0.8em;
            font-weight: bold;
            margin-left: 10px;
        }
        
        .badge-user {
            background: #48bb78;
            color: white;
            padding: 3px 10px;
            border-radius: 15px;
            font-size: 0.8em;
            margin-left: 10px;
        }
        
        .info-box {
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 15px;
            margin-bottom: 20px;
            border-radius: 4px;
        }
        
        .debug-info {
            background: #f8f9fa;
            border: 1px solid #dee2e6;
            padding: 10px;
            border-radius: 4px;
            font-size: 0.85em;
            margin-top: 10px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="form-container" style="max-width: 550px;">
            <h2 style="text-align: center; margin-bottom: 30px;">
                📝 Crear Cuenta
            </h2>
            
            <?php echo $mensaje; ?>
            
            <form method="POST" action="" id="registroForm">
                <!-- Datos personales -->
                <div style="background: #f8fafc; padding: 20px; border-radius: 8px; margin-bottom: 20px;">
                    <h3 style="margin-top: 0; margin-bottom: 20px; color: #4a5568;">👤 Información Personal</h3>
                    
                    <div class="form-group">
                        <label for="nombre_usuario">Usuario</label>
                        <input type="text" id="nombre_usuario" name="nombre_usuario" 
                               required minlength="3" maxlength="50"
                               placeholder="Ej: juan123"
                               value="<?php echo isset($_POST['nombre_usuario']) ? htmlspecialchars($_POST['nombre_usuario']) : ''; ?>">
                    </div>
                    
                    <div class="form-group">
                        <label for="email">Email</label>
                        <input type="email" id="email" name="email" required
                               placeholder="ejemplo@correo.com"
                               value="<?php echo isset($_POST['email']) ? htmlspecialchars($_POST['email']) : ''; ?>">
                    </div>
                </div>
                
                <!-- Contraseñas -->
                <div style="background: #f8fafc; padding: 20px; border-radius: 8px; margin-bottom: 20px;">
                    <h3 style="margin-top: 0; margin-bottom: 20px; color: #4a5568;">🔒 Seguridad</h3>
                    
                    <div class="form-group">
                        <label for="password">Contraseña</label>
                        <input type="password" id="password" name="password" 
                               required minlength="6"
                               placeholder="Mínimo 6 caracteres">
                    </div>
                    
                    <div class="form-group">
                        <label for="confirm_password">Confirmar Contraseña</label>
                        <input type="password" id="confirm_password" name="confirm_password" 
                               required minlength="6"
                               placeholder="Repite tu contraseña">
                    </div>
                </div>
                
                <!-- SELECTOR DE ROL - CORREGIDO -->
                <div class="role-selector">
                    <div style="display: flex; align-items: center; justify-content: space-between;">
                        <h3 style="margin: 0; color: white;">🎭 Elige tu tipo de cuenta</h3>
                        <span style="background: rgba(255,255,255,0.2); padding: 5px 10px; border-radius: 20px; font-size: 0.9em;">
                            Selecciona una opción
                        </span>
                    </div>
                    
                    <div class="role-option">
                        <!-- Opción Usuario Normal (VALOR 0) -->
                        <label class="role-card user-card <?php echo (!isset($_POST['es_admin']) || $_POST['es_admin'] == 0) ? 'selected' : ''; ?>" id="card-user">
                            <div class="role-icon">👤</div>
                            <div class="role-title">Usuario Normal</div>
                            <div class="role-desc">Acceso básico al sistema</div>
                            <div style="margin-top: 10px;">
                                <span class="badge-user">Recomendado</span>
                            </div>
                            <input type="radio" name="es_admin" value="0" class="radio-input" 
                                   <?php echo (!isset($_POST['es_admin']) || $_POST['es_admin'] == 0) ? 'checked' : ''; ?>>
                        </label>
                        
                        <!-- Opción Administrador (VALOR 1) -->
                        <label class="role-card admin-card <?php echo (isset($_POST['es_admin']) && $_POST['es_admin'] == 1) ? 'selected' : ''; ?>" id="card-admin">
                            <div class="role-icon">👑</div>
                            <div class="role-title">Administrador</div>
                            <div class="role-desc">Acceso total al panel de control</div>
                            <div style="margin-top: 10px;">
                                <span class="badge-admin">Poderes especiales</span>
                            </div>
                            <input type="radio" name="es_admin" value="1" class="radio-input"
                                   <?php echo (isset($_POST['es_admin']) && $_POST['es_admin'] == 1) ? 'checked' : ''; ?>>
                        </label>
                    </div>
                    
                    <div style="margin-top: 15px; font-size: 0.9em; text-align: center; color: rgba(255,255,255,0.9);">
                        ⚡ Tú eliges: ¿Usuario normal o Administrador?
                    </div>
                </div>
                
                <!-- Botón de registro -->
                <button type="submit" class="btn btn-primary btn-block" style="font-size: 1.2em; padding: 15px; margin-top: 10px;">
                    📝 Crear cuenta
                </button>
                
                <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 20px;">
                    <hr style="flex: 1; border: none; border-top: 1px solid #e2e8f0;">
                    <span style="padding: 0 10px; color: #a0aec0;">o</span>
                    <hr style="flex: 1; border: none; border-top: 1px solid #e2e8f0;">
                </div>
                
                <p style="text-align: center; margin-top: 20px;">
                    ¿Ya tienes cuenta? 
                    <a href="login.php" style="color: #667eea; font-weight: bold; text-decoration: none;">
                        Inicia sesión aquí
                    </a>
                </p>
            </form>
            
           
            <!-- Debug info (visible solo para pruebas) -->
            <?php if(isset($_POST['es_admin'])): ?>
            <div class="debug-info">
                <strong>🔧 Debug:</strong><br>
                Valor enviado: es_admin = <?php echo $_POST['es_admin']; ?> 
                (<?php echo $_POST['es_admin'] == 1 ? '👑 ADMIN' : '👤 USUARIO NORMAL'; ?>)
            </div>
            <?php endif; ?>
        </div>
    </div>
    
    <script>
    // Seleccionar tarjeta visualmente
    document.querySelectorAll('.role-card').forEach(card => {
        card.addEventListener('click', function() {
            // Remover selección de todas las tarjetas
            document.querySelectorAll('.role-card').forEach(c => {
                c.classList.remove('selected');
            });
            
            // Agregar selección a la tarjeta clickeada
            this.classList.add('selected');
            
            // Marcar el radio button correspondiente
            let radio = this.querySelector('input[type="radio"]');
            if (radio) {
                radio.checked = true;
            }
        });
    });
    
    // Validar contraseñas coincidentes
    document.getElementById('confirm_password').addEventListener('keyup', function() {
        var password = document.getElementById('password').value;
        var confirm = this.value;
        
        if (password !== confirm) {
            this.style.borderColor = '#dc3545';
            this.setCustomValidity('Las contraseñas no coinciden');
        } else {
            this.style.borderColor = '#28a745';
            this.setCustomValidity('');
        }
    });
    
    document.getElementById('password').addEventListener('keyup', function() {
        var confirm = document.getElementById('confirm_password').value;
        if (confirm !== '') {
            if (this.value !== confirm) {
                document.getElementById('confirm_password').style.borderColor = '#dc3545';
            } else {
                document.getElementById('confirm_password').style.borderColor = '#28a745';
            }
        }
    });
    </script>
</body>
</html>