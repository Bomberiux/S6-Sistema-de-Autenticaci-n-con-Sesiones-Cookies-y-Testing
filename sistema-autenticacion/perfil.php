<?php
// perfil.php
require_once 'includes/Auth.php';
require_once 'includes/funciones.php';

$auth = new Auth();

if (!$auth->estaAutenticado()) {
    redirigir('login.php');
}

$usuario = $auth->getUsuarioActual();
$mensaje = '';
$error = '';

// Procesar formulario de edición
if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    if (isset($_POST['accion'])) {
        $db = new Database();
        $conn = $db->getConnection();
        
        // ============================================
        // ACTUALIZAR DATOS DEL PERFIL
        // ============================================
        if ($_POST['accion'] == 'actualizar_perfil') {
            $nuevo_email = sanitizar($_POST['email']);
            $nuevo_usuario = sanitizar($_POST['nombre_usuario']);
            
            // Validaciones
            $errores = [];
            
            if (strlen($nuevo_usuario) < 3) {
                $errores[] = "El nombre de usuario debe tener al menos 3 caracteres";
            }
            
            if (!filter_var($nuevo_email, FILTER_VALIDATE_EMAIL)) {
                $errores[] = "Email no válido";
            }
            
            // Verificar si el email ya existe (excepto el del usuario actual)
            $query = "SELECT id FROM usuarios WHERE email = :email AND id != :id";
            $stmt = $conn->prepare($query);
            $stmt->bindValue(':email', $nuevo_email);
            $stmt->bindValue(':id', $usuario['id']);
            $stmt->execute();
            
            if ($stmt->rowCount() > 0) {
                $errores[] = "El email ya está registrado por otro usuario";
            }
            
            // Verificar si el usuario ya existe (excepto el del usuario actual)
            $query = "SELECT id FROM usuarios WHERE nombre_usuario = :usuario AND id != :id";
            $stmt = $conn->prepare($query);
            $stmt->bindValue(':usuario', $nuevo_usuario);
            $stmt->bindValue(':id', $usuario['id']);
            $stmt->execute();
            
            if ($stmt->rowCount() > 0) {
                $errores[] = "El nombre de usuario ya está registrado por otro usuario";
            }
            
            if (empty($errores)) {
                $query = "UPDATE usuarios SET nombre_usuario = :usuario, email = :email WHERE id = :id";
                $stmt = $conn->prepare($query);
                $stmt->bindValue(':usuario', $nuevo_usuario);
                $stmt->bindValue(':email', $nuevo_email);
                $stmt->bindValue(':id', $usuario['id']);
                
                if ($stmt->execute()) {
                    $_SESSION['username'] = $nuevo_usuario;
                    $_SESSION['email'] = $nuevo_email;
                    $usuario = $auth->getUsuarioActual();
                    $mensaje = "✅ Datos actualizados correctamente";
                } else {
                    $error = "❌ Error al actualizar los datos";
                }
            } else {
                foreach ($errores as $err) {
                    $error .= "<div>❌ " . $err . "</div>";
                }
            }
        }
        
        // ============================================
        // CAMBIAR CONTRASEÑA
        // ============================================
        if ($_POST['accion'] == 'cambiar_password') {
            $password_actual = $_POST['password_actual'];
            $password_nueva = $_POST['password_nueva'];
            $password_confirm = $_POST['password_confirm'];
            
            $errores = [];
            
            // Verificar contraseña actual
            $query = "SELECT password FROM usuarios WHERE id = :id";
            $stmt = $conn->prepare($query);
            $stmt->bindValue(':id', $usuario['id']);
            $stmt->execute();
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            
            if (!password_verify($password_actual, $row['password'])) {
                $errores[] = "La contraseña actual es incorrecta";
            }
            
            if (strlen($password_nueva) < 6) {
                $errores[] = "La nueva contraseña debe tener al menos 6 caracteres";
            }
            
            if ($password_nueva !== $password_confirm) {
                $errores[] = "Las contraseñas no coinciden";
            }
            
            if ($password_actual === $password_nueva) {
                $errores[] = "La nueva contraseña debe ser diferente a la actual";
            }
            
            if (empty($errores)) {
                $password_hash = password_hash($password_nueva, PASSWORD_DEFAULT);
                $query = "UPDATE usuarios SET password = :password WHERE id = :id";
                $stmt = $conn->prepare($query);
                $stmt->bindValue(':password', $password_hash);
                $stmt->bindValue(':id', $usuario['id']);
                
                if ($stmt->execute()) {
                    $mensaje = "✅ Contraseña actualizada correctamente";
                    
                    // Opcional: Cerrar otras sesiones por seguridad
                    if (isset($_POST['cerrar_otras_sesiones'])) {
                        $auth->cerrarTodasSesionesExceptoActual();
                        $mensaje .= " y se cerraron las otras sesiones";
                    }
                } else {
                    $error = "❌ Error al cambiar la contraseña";
                }
            } else {
                foreach ($errores as $err) {
                    $error .= "<div>❌ " . $err . "</div>";
                }
            }
        }
    }
}

// Obtener sesiones activas
$sesiones = $auth->getSesionesActivas();
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Perfil de Usuario</title>
    <link rel="stylesheet" href="css/estilo.css">
    <style>
        .profile-tabs {
            display: flex;
            gap: 10px;
            margin-bottom: 30px;
            border-bottom: 2px solid #e2e8f0;
            padding-bottom: 10px;
        }
        
        .tab-btn {
            padding: 10px 20px;
            border: none;
            background: none;
            cursor: pointer;
            font-size: 1em;
            color: #718096;
            border-radius: 5px;
            transition: all 0.3s;
        }
        
        .tab-btn:hover {
            background: #f7fafc;
            color: #4a5568;
        }
        
        .tab-btn.active {
            background: #667eea;
            color: white;
        }
        
        .tab-content {
            display: none;
            padding: 20px;
            background: white;
            border-radius: 8px;
            margin-top: 20px;
        }
        
        .tab-content.active {
            display: block;
        }
        
        .form-group {
            margin-bottom: 20px;
        }
        
        .form-group label {
            display: block;
            margin-bottom: 5px;
            font-weight: 600;
            color: #4a5568;
        }
        
        .form-group input {
            width: 100%;
            padding: 10px;
            border: 1px solid #e2e8f0;
            border-radius: 5px;
            font-size: 1em;
        }
        
        .form-group input:focus {
            outline: none;
            border-color: #667eea;
            box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.1);
        }
        
        .form-group input[readonly] {
            background: #f7fafc;
            cursor: not-allowed;
        }
        
        .alert {
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
        }
        
        .alert-success {
            background: #c6f6d5;
            color: #22543d;
            border: 1px solid #9ae6b4;
        }
        
        .alert-error {
            background: #fed7d7;
            color: #742a2a;
            border: 1px solid #fc8181;
        }
        
        .password-strength {
            margin-top: 5px;
            font-size: 0.85em;
        }
        
        .current-session {
            background-color: #e6fffa;
            border-left: 4px solid #319795;
        }
        
        .btn-expulsar {
            background: #f56565;
            color: white;
            border: none;
            padding: 5px 10px;
            border-radius: 4px;
            cursor: pointer;
            font-size: 0.85em;
        }
        
        .btn-expulsar:hover {
            background: #e53e3e;
        }
    </style>
</head>
<body>
    <div class="container">
        <nav class="navbar">
            <div class="nav-brand">🔐 Sistema Auth</div>
            <div class="nav-menu">
                <span>👋 ¡Hola, <?php echo htmlspecialchars($usuario['username']); ?>!</span>
                <?php if ($usuario['es_admin']): ?>
                    <a href="admin-sesiones.php" class="btn btn-sm btn-warning">👑 Admin Sesiones</a>
                <?php endif; ?>
                <a href="logout.php" class="btn btn-sm btn-danger">🚪 Cerrar Sesión</a>
            </div>
        </nav>
        
        <div style="max-width: 900px; margin: 0 auto;">
            <!-- Mensajes -->
            <?php if ($mensaje): ?>
                <div class="alert alert-success"><?php echo $mensaje; ?></div>
            <?php endif; ?>
            
            <?php if ($error): ?>
                <div class="alert alert-error"><?php echo $error; ?></div>
            <?php endif; ?>
            
            <!-- TABS -->
            <div class="profile-tabs">
                <button class="tab-btn active" onclick="openTab(event, 'perfil')">👤 Mi Perfil</button>
                <button class="tab-btn" onclick="openTab(event, 'editar')">✏️ Editar Datos</button>
                <button class="tab-btn" onclick="openTab(event, 'password')">🔒 Cambiar Contraseña</button>
                <button class="tab-btn" onclick="openTab(event, 'sesiones')">📱 Mis Sesiones</button>
            </div>
            
            <!-- TAB 1: VER PERFIL -->
            <div id="perfil" class="tab-content active">
                <div style="text-align: center; margin-bottom: 30px;">
                    <div style="font-size: 5em; color: #667eea;">👤</div>
                    <h2 style="margin: 10px 0; color: #2d3748;"><?php echo htmlspecialchars($usuario['username']); ?></h2>
                    <span style="background: <?php echo $usuario['es_admin'] ? '#ffc107' : '#48bb78'; ?>; color: white; padding: 5px 15px; border-radius: 20px;">
                        <?php echo $usuario['es_admin'] ? '👑 Administrador' : '👤 Usuario'; ?>
                    </span>
                </div>
                
                <div style="background: #f7fafc; padding: 30px; border-radius: 10px;">
                    <div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 20px;">
                        <div>
                            <label style="font-weight: bold; color: #4a5568;">ID de Usuario:</label>
                            <p style="margin: 5px 0; color: #2d3748;">#<?php echo $usuario['id']; ?></p>
                        </div>
                        <div>
                            <label style="font-weight: bold; color: #4a5568;">Email:</label>
                            <p style="margin: 5px 0; color: #2d3748;"><?php echo htmlspecialchars($usuario['email']); ?></p>
                        </div>
                        <div>
                            <label style="font-weight: bold; color: #4a5568;">Usuario:</label>
                            <p style="margin: 5px 0; color: #2d3748;"><?php echo htmlspecialchars($usuario['username']); ?></p>
                        </div>
                        <div>
                            <label style="font-weight: bold; color: #4a5568;">Miembro desde:</label>
                            <p style="margin: 5px 0; color: #2d3748;">
                                <?php
                                $db = new Database();
                                $conn = $db->getConnection();
                                $query = "SELECT fecha_registro FROM usuarios WHERE id = :id";
                                $stmt = $conn->prepare($query);
                                $stmt->bindValue(':id', $usuario['id']);
                                $stmt->execute();
                                $fecha = $stmt->fetch(PDO::FETCH_ASSOC);
                                echo date('d/m/Y', strtotime($fecha['fecha_registro']));
                                ?>
                            </p>
                        </div>
                    </div>
                </div>
            </div>
            
            <!-- TAB 2: EDITAR DATOS -->
            <div id="editar" class="tab-content">
                <h3 style="margin-bottom: 20px; color: #2d3748;">✏️ Editar Información Personal</h3>
                
                <form method="POST" action="">
                    <input type="hidden" name="accion" value="actualizar_perfil">
                    
                    <div class="form-group">
                        <label for="nombre_usuario">👤 Nombre de Usuario</label>
                        <input type="text" id="nombre_usuario" name="nombre_usuario" 
                               value="<?php echo htmlspecialchars($usuario['username']); ?>" 
                               required minlength="3">
                    </div>
                    
                    <div class="form-group">
                        <label for="email">📧 Email</label>
                        <input type="email" id="email" name="email" 
                               value="<?php echo htmlspecialchars($usuario['email']); ?>" 
                               required>
                    </div>
                    
                    <div style="background: #ebf8ff; padding: 15px; border-radius: 5px; margin-bottom: 20px; border-left: 4px solid #4299e1;">
                        <strong>ℹ️ Información:</strong>
                        <p style="margin: 5px 0 0 0; color: #2c5282; font-size: 0.9em;">
                            Tu ID de usuario no se puede cambiar. Si cambias tu email, úsalo para iniciar sesión.
                        </p>
                    </div>
                    
                    <button type="submit" class="btn btn-primary">💾 Guardar Cambios</button>
                </form>
            </div>
            
            <!-- TAB 3: CAMBIAR CONTRASEÑA -->
            <div id="password" class="tab-content">
                <h3 style="margin-bottom: 20px; color: #2d3748;">🔒 Cambiar Contraseña</h3>
                
                <form method="POST" action="" id="cambiar_password">
                    <input type="hidden" name="accion" value="cambiar_password">
                    
                    <div class="form-group">
                        <label for="password_actual">🔐 Contraseña Actual</label>
                        <input type="password" id="password_actual" name="password_actual" required>
                    </div>
                    
                    <div class="form-group">
                        <label for="password_nueva">🆕 Nueva Contraseña</label>
                        <input type="password" id="password_nueva" name="password_nueva" required minlength="6">
                        <div id="password-strength" class="password-strength"></div>
                    </div>
                    
                    <div class="form-group">
                        <label for="password_confirm">✅ Confirmar Nueva Contraseña</label>
                        <input type="password" id="password_confirm" name="password_confirm" required minlength="6">
                    </div>
                    
                    <div class="form-group checkbox" style="margin-bottom: 20px;">
                        <label style="display: flex; align-items: center; gap: 10px;">
                            <input type="checkbox" name="cerrar_otras_sesiones" value="1" checked>
                            <span style="font-weight: normal;">Cerrar todas las demás sesiones por seguridad</span>
                        </label>
                    </div>
                    
                    <div style="background: #fff3cd; padding: 15px; border-radius: 5px; margin-bottom: 20px; border-left: 4px solid #ffc107;">
                        <strong>⚠️ Recomendación:</strong>
                        <p style="margin: 5px 0 0 0; color: #856404; font-size: 0.9em;">
                            Usa una contraseña fuerte con al menos 8 caracteres, combinando letras mayúsculas, minúsculas y números.
                        </p>
                    </div>
                    
                    <button type="submit" class="btn btn-warning">🔄 Cambiar Contraseña</button>
                </form>
            </div>
            
            <!-- TAB 4: MIS SESIONES -->
            <div id="sesiones" class="tab-content">
                <h3 style="margin-bottom: 20px; color: #2d3748;">📱 Mis Sesiones Activas</h3>
                
                <?php if (count($sesiones) > 0): ?>
                    <div style="overflow-x: auto;">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>Inicio</th>
                                    <th>Última Actividad</th>
                                    <th>IP</th>
                                    <th>Dispositivo</th>
                                    <th>Estado</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach($sesiones as $sesion): 
                                    $es_actual = ($sesion['token_sesion'] == $_SESSION['session_token']);
                                ?>
                                <tr class="<?php echo $es_actual ? 'current-session' : ''; ?>">
                                    <td><?php echo date('d/m/Y H:i', strtotime($sesion['fecha_inicio'])); ?></td>
                                    <td><?php echo date('d/m/Y H:i', strtotime($sesion['ultima_actividad'])); ?></td>
                                    <td><?php echo htmlspecialchars($sesion['ip_address']); ?></td>
                                    <td>
                                        <?php 
                                        $ua = htmlspecialchars($sesion['user_agent']);
                                        if (strpos($ua, 'Windows') !== false) echo '🪟 ';
                                        elseif (strpos($ua, 'Mac') !== false) echo '🍎 ';
                                        elseif (strpos($ua, 'Linux') !== false) echo '🐧 ';
                                        elseif (strpos($ua, 'iPhone') !== false) echo '📱 ';
                                        elseif (strpos($ua, 'Android') !== false) echo '🤖 ';
                                        else echo '💻 ';
                                        echo substr($ua, 0, 40) . '...';
                                        ?>
                                    </td>
                                    <td>
                                        <?php if($es_actual): ?>
                                            <span style="background: #48bb78; color: white; padding: 3px 10px; border-radius: 15px;">✅ Esta sesión</span>
                                        <?php else: ?>
                                            <span style="background: #a0aec0; color: white; padding: 3px 10px; border-radius: 15px;">🟢 Activa</span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                    
                    <form method="POST" action="admin-sesiones.php" style="margin-top: 20px;">
                        <input type="hidden" name="cerrar_todas" value="1">
                        <button type="submit" class="btn btn-warning" 
                                onclick="return confirm('¿Cerrar todas las demás sesiones?')">
                            🔒 Cerrar otras sesiones
                        </button>
                    </form>
                    
                <?php else: ?>
                    <div style="text-align: center; padding: 40px; background: #f7fafc; border-radius: 8px;">
                        <div style="font-size: 3em; color: #cbd5e0;">📭</div>
                        <h4 style="color: #4a5568; margin: 10px 0;">No hay sesiones activas</h4>
                        <p style="color: #718096;">Todas tus sesiones han sido cerradas.</p>
                    </div>
                <?php endif; ?>
            </div>
        </div>
    </div>
    
    <script>
    // Función para cambiar pestañas
    function openTab(event, tabId) {
        // Ocultar todos los contenidos
        var contents = document.getElementsByClassName('tab-content');
        for (var i = 0; i < contents.length; i++) {
            contents[i].classList.remove('active');
        }
        
        // Desactivar todos los botones
        var buttons = document.getElementsByClassName('tab-btn');
        for (var i = 0; i < buttons.length; i++) {
            buttons[i].classList.remove('active');
        }
        
        // Activar el tab seleccionado
        document.getElementById(tabId).classList.add('active');
        event.currentTarget.classList.add('active');
    }
    
    // Validar contraseñas en tiempo real
    document.addEventListener('DOMContentLoaded', function() {
        const password = document.getElementById('password_nueva');
        const confirm = document.getElementById('password_confirm');
        const strength = document.getElementById('password-strength');
        
        if (password) {
            password.addEventListener('input', function() {
                var val = this.value;
                var fuerza = 0;
                
                if (val.length >= 6) fuerza += 1;
                if (val.length >= 8) fuerza += 1;
                if (val.match(/[A-Z]/)) fuerza += 1;
                if (val.match(/[0-9]/)) fuerza += 1;
                if (val.match(/[^a-zA-Z0-9]/)) fuerza += 1;
                
                var texto = '';
                var color = '';
                
                if (val.length === 0) {
                    texto = '';
                } else if (fuerza <= 2) {
                    texto = 'Débil';
                    color = '#e53e3e';
                } else if (fuerza <= 3) {
                    texto = 'Media';
                    color = '#dd6b20';
                } else if (fuerza <= 4) {
                    texto = 'Fuerte';
                    color = '#38a169';
                } else {
                    texto = 'Muy fuerte';
                    color = '#319795';
                }
                
                strength.textContent = texto;
                strength.style.color = color;
            });
        }
        
        if (confirm) {
            confirm.addEventListener('keyup', function() {
                var pass = password.value;
                var conf = this.value;
                
                if (pass !== conf) {
                    this.style.borderColor = '#e53e3e';
                    this.setCustomValidity('Las contraseñas no coinciden');
                } else {
                    this.style.borderColor = '#38a169';
                    this.setCustomValidity('');
                }
            });
        }
    });
    
    // Mostrar tab según hash de URL
    window.addEventListener('load', function() {
        if (window.location.hash === '#editar') {
            document.querySelector('.tab-btn[onclick*="editar"]').click();
        } else if (window.location.hash === '#password') {
            document.querySelector('.tab-btn[onclick*="password"]').click();
        } else if (window.location.hash === '#sesiones') {
            document.querySelector('.tab-btn[onclick*="sesiones"]').click();
        }
    });
    </script>
</body>
</html>