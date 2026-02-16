<?php
// admin-sesiones.php
require_once 'includes/Auth.php';
require_once 'includes/funciones.php';

$auth = new Auth();

if (!$auth->estaAutenticado() || !$auth->esAdmin()) {
    redirigir('perfil.php');
}

$mensaje = '';
$db = new Database();
$conn = $db->getConnection();

// Procesar expulsión inmediata
if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    if (isset($_POST['expulsar_sesion'])) {
        $token = sanitizar($_POST['token_sesion']);
        $usuario_id = (int)$_POST['usuario_id'];
        
        if ($token != $_SESSION['session_token']) { // No expulsarse a sí mismo
            if ($auth->expulsarSesionInmediata($token, $usuario_id)) {
                $mensaje = mostrarExito('✅ Sesión expulsada exitosamente. El usuario será deslogueado en su próximo clic.');
            } else {
                $mensaje = mostrarError('❌ Error al expulsar la sesión');
            }
        } else {
            $mensaje = mostrarError('❌ No puedes expulsar tu propia sesión actual');
        }
    }
    
    if (isset($_POST['cerrar_todas'])) {
        if ($auth->cerrarTodasSesionesExceptoActual()) {
            $mensaje = mostrarExito('✅ Todas las demás sesiones han sido cerradas');
        }
    }
}

// Obtener TODAS las sesiones activas con información de usuarios
$sesiones = $auth->getTodasSesionesActivas();
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Panel de Administración - Sesiones Activas</title>
    <link rel="stylesheet" href="css/estilo.css">
    <style>
        .current-session {
            background-color: #d4edda !important;
            border-left: 4px solid #28a745;
        }
        .badge {
            padding: 3px 8px;
            border-radius: 12px;
            font-size: 0.8em;
            font-weight: bold;
        }
        .badge-admin {
            background: #ffc107;
            color: #000;
        }
        .badge-user {
            background: #6c757d;
            color: white;
        }
        .badge-current {
            background: #28a745;
            color: white;
        }
        .session-info {
            font-size: 0.85em;
            color: #6c757d;
        }
    </style>
</head>
<body>
    <div class="container">
        <nav class="navbar">
            <div class="nav-brand">👑 Panel de Administración</div>
            <div class="nav-menu">
                <a href="perfil.php" class="btn btn-sm btn-primary">Mi Perfil</a>
                <a href="logout.php" class="btn btn-sm btn-danger">Cerrar Sesión</a>
            </div>
        </nav>
        
        <div class="admin-container">
            <h2>🛡️ Sesiones Activas en el Sistema</h2>
            
            <?php echo $mensaje; ?>
            
            <div class="admin-actions">
                <form method="POST" action="">
                    <button type="submit" name="cerrar_todas" value="1" 
                            class="btn btn-warning"
                            onclick="return confirm('¿Cerrar todas tus otras sesiones?')">
                        🔒 Cerrar mis otras sesiones
                    </button>
                </form>
            </div>
            
            <div style="margin-top: 30px;">
                <h3>📊 Sesiones Activas: <?php echo count($sesiones); ?></h3>
                
                <?php if (count($sesiones) > 0): ?>
                    <div style="overflow-x: auto;">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>Usuario</th>
                                    <th>Rol</th>
                                    <th>Inicio Sesión</th>
                                    <th>Última Actividad</th>
                                    <th>IP</th>
                                    <th>Dispositivo</th>
                                    <th>Estado</th>
                                    <th>Acción</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach($sesiones as $sesion): 
                                    $es_sesion_actual = ($sesion['token_sesion'] == $_SESSION['session_token']);
                                ?>
                                <tr class="<?php echo $es_sesion_actual ? 'current-session' : ''; ?>">
                                    <td>
                                        <strong><?php echo htmlspecialchars($sesion['nombre_usuario']); ?></strong>
                                        <br>
                                        <small class="session-info"><?php echo htmlspecialchars($sesion['email']); ?></small>
                                    </td>
                                    <td>
                                        <?php if($sesion['es_admin']): ?>
                                            <span class="badge badge-admin">👑 ADMIN</span>
                                        <?php else: ?>
                                            <span class="badge badge-user">👤 USER</span>
                                        <?php endif; ?>
                                    </td>
                                    <td><?php echo date('d/m/Y H:i:s', strtotime($sesion['fecha_inicio'])); ?></td>
                                    <td><?php echo date('d/m/Y H:i:s', strtotime($sesion['ultima_actividad'])); ?></td>
                                    <td><?php echo htmlspecialchars($sesion['ip_address']); ?></td>
                                    <td>
                                        <?php 
                                        $ua = htmlspecialchars($sesion['user_agent']);
                                        if (strlen($ua) > 40) {
                                            echo substr($ua, 0, 40) . '...';
                                        } else {
                                            echo $ua ?: 'Desconocido';
                                        }
                                        ?>
                                    </td>
                                    <td>
                                        <?php if($es_sesion_actual): ?>
                                            <span class="badge badge-current">✅ SESIÓN ACTUAL</span>
                                        <?php else: ?>
                                            <span class="badge" style="background: #17a2b8; color: white;">🟢 Activa</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if(!$es_sesion_actual): ?>
                                            <form method="POST" action="" style="display: inline;">
                                                <input type="hidden" name="token_sesion" value="<?php echo $sesion['token_sesion']; ?>">
                                                <input type="hidden" name="usuario_id" value="<?php echo $sesion['usuario_id']; ?>">
                                                <button type="submit" name="expulsar_sesion" 
                                                        class="btn btn-sm btn-danger"
                                                        onclick="return confirm('⚠️ ¿Expulsar esta sesión?\n\nEl usuario será deslogueado inmediatamente en su próximo clic.')">
                                                    🚫 Expulsar Ahora
                                                </button>
                                            </form>
                                        <?php else: ?>
                                            <span style="color: #6c757d; font-style: italic;">Tu sesión</span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php else: ?>
                    <div style="text-align: center; padding: 50px; background: #f8f9fa; border-radius: 8px;">
                        <h4 style="color: #6c757d;">🎉 No hay sesiones activas</h4>
                        <p>Todos los usuarios están desconectados actualmente.</p>
                    </div>
                <?php endif; ?>
            </div>
            
            <!-- Estadísticas rápidas -->
            <?php
            $total_sesiones = count($sesiones);
            $total_usuarios = 0;
            $usuarios_unicos = [];
            foreach($sesiones as $s) {
                if (!in_array($s['usuario_id'], $usuarios_unicos)) {
                    $usuarios_unicos[] = $s['usuario_id'];
                }
            }
            $total_usuarios_conectados = count($usuarios_unicos);
            ?>
            
            <div style="margin-top: 40px; padding: 20px; background: #f8f9fa; border-radius: 8px;">
                <h4>📈 Estadísticas en Tiempo Real</h4>
                <div style="display: flex; gap: 30px; margin-top: 15px; flex-wrap: wrap;">
                    <div style="background: white; padding: 15px; border-radius: 8px; flex: 1; min-width: 200px;">
                        <div style="font-size: 2em; color: #007bff;"><?php echo $total_sesiones; ?></div>
                        <div style="color: #6c757d;">Sesiones Activas</div>
                    </div>
                    <div style="background: white; padding: 15px; border-radius: 8px; flex: 1; min-width: 200px;">
                        <div style="font-size: 2em; color: #28a745;"><?php echo $total_usuarios_conectados; ?></div>
                        <div style="color: #6c757d;">Usuarios Conectados</div>
                    </div>
                    <div style="background: white; padding: 15px; border-radius: 8px; flex: 1; min-width: 200px;">
                        <div style="font-size: 2em; color: #ffc107;"><?php 
                            $admins = 0;
                            foreach($sesiones as $s) {
                                if($s['es_admin']) $admins++;
                            }
                            echo $admins;
                        ?></div>
                        <div style="color: #6c757d;">Administradores Online</div>
                    </div>
                </div>
            </div>
            
            <!-- Información adicional -->
            <div style="margin-top: 30px; padding: 15px; background: #e7f3ff; border-left: 4px solid #17a2b8; border-radius: 4px;">
                <strong>ℹ️ Información:</strong>
                <ul style="margin: 10px 0 0 20px; color: #495057;">
                    <li>✅ Al hacer clic en "Expulsar Ahora", el usuario será deslogueado en su próximo clic o recarga de página.</li>
                    <li>✅ También se eliminan sus tokens "Recordarme" para que no pueda volver a entrar automáticamente.</li>
                    <li>✅ Las sesiones expulsadas se limpian automáticamente después de 24 horas.</li>
                    <li>⚠️ No puedes expulsar tu propia sesión activa.</li>
                </ul>
            </div>
        </div>
    </div>
</body>
</html>