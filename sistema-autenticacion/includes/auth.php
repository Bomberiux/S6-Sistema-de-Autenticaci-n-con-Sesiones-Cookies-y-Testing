<?php
require_once __DIR__ . '/../config/database.php';

class Auth {
    private $conn;
    private $db;
    
    public function __construct() {
        $this->db = new Database();
        $this->conn = $this->db->getConnection();
        
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
    }
    
    public function registrar($nombre_usuario, $email, $password) {
        try {
            $query = "SELECT id FROM usuarios WHERE nombre_usuario = :usuario OR email = :email";
            $stmt = $this->conn->prepare($query);
            $stmt->bindParam(':usuario', $nombre_usuario);
            $stmt->bindParam(':email', $email);
            $stmt->execute();
            
            if ($stmt->rowCount() > 0) {
                return ['success' => false, 'message' => 'El usuario o email ya está registrado'];
            }
            
            $password_hash = password_hash($password, PASSWORD_DEFAULT);
            
            $query = "INSERT INTO usuarios (nombre_usuario, email, password) 
                      VALUES (:usuario, :email, :password)";
            $stmt = $this->conn->prepare($query);
            $stmt->bindParam(':usuario', $nombre_usuario);
            $stmt->bindParam(':email', $email);
            $stmt->bindParam(':password', $password_hash);
            
            if ($stmt->execute()) {
                return ['success' => true, 'message' => 'Registro exitoso'];
            }
            
            return ['success' => false, 'message' => 'Error al registrar'];
            
        } catch(PDOException $e) {
            return ['success' => false, 'message' => 'Error: ' . $e->getMessage()];
        }
    }
    
    public function login($usuario, $password, $recordar = false) {
        try {
            $query = "SELECT id, nombre_usuario, email, password, es_admin 
                      FROM usuarios WHERE nombre_usuario = :usuario OR email = :email";
            $stmt = $this->conn->prepare($query);
            $stmt->bindParam(':usuario', $usuario);
            $stmt->bindParam(':email', $usuario);
            $stmt->execute();
            
            if ($stmt->rowCount() == 1) {
                $row = $stmt->fetch(PDO::FETCH_ASSOC);
                
                if (password_verify($password, $row['password'])) {
                    session_regenerate_id(true);
                    
                    $_SESSION['user_id'] = $row['id'];
                    $_SESSION['username'] = $row['nombre_usuario'];
                    $_SESSION['email'] = $row['email'];
                    $_SESSION['es_admin'] = $row['es_admin'];
                    $_SESSION['login_time'] = time();
                    
                    $this->registrarSesionActiva($row['id']);
                    $this->actualizarUltimoAcceso($row['id']);
                    
                    if ($recordar) {
                        $this->crearCookieRecordar($row['id']);
                    }
                    
                    return ['success' => true, 'message' => 'Login exitoso'];
                }
            }
            
            return ['success' => false, 'message' => 'Usuario o contraseña incorrectos'];
            
        } catch(PDOException $e) {
            return ['success' => false, 'message' => 'Error: ' . $e->getMessage()];
        }
    }
    
    private function registrarSesionActiva($usuario_id) {
        try {
            $token = md5(uniqid(rand(), true));
            $user_agent = $_SERVER['HTTP_USER_AGENT'] ?? '';
            $ip_address = $_SERVER['REMOTE_ADDR'] ?? '';
            
            $query = "INSERT INTO sesiones_activas (usuario_id, token_sesion, user_agent, ip_address) 
                      VALUES (:usuario_id, :token, :user_agent, :ip_address)";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':usuario_id', $usuario_id);
            $stmt->bindValue(':token', $token);
            $stmt->bindValue(':user_agent', $user_agent);
            $stmt->bindValue(':ip_address', $ip_address);
            $stmt->execute();
            
            $_SESSION['session_token'] = $token;
        } catch(Exception $e) {
            error_log("Error registrar sesion: " . $e->getMessage());
        }
    }
    
    private function crearCookieRecordar($usuario_id) {
        try {
            $selector = md5(uniqid(rand(), true));
            $token = md5(uniqid(rand(), true));
            $expira = time() + (30 * 24 * 60 * 60);
            $hashed_token = hash('sha256', $token);
            $expira_sql = date('Y-m-d H:i:s', $expira);
            
            $query = "DELETE FROM tokens_recordar WHERE usuario_id = :usuario_id";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':usuario_id', $usuario_id);
            $stmt->execute();
            
            $query = "INSERT INTO tokens_recordar (usuario_id, selector, token, expiracion, user_agent, ip_address) 
                      VALUES (:usuario_id, :selector, :token, :expiracion, :user_agent, :ip_address)";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':usuario_id', $usuario_id);
            $stmt->bindValue(':selector', $selector);
            $stmt->bindValue(':token', $hashed_token);
            $stmt->bindValue(':expiracion', $expira_sql);
            $stmt->bindValue(':user_agent', $_SERVER['HTTP_USER_AGENT'] ?? '');
            $stmt->bindValue(':ip_address', $_SERVER['REMOTE_ADDR'] ?? '');
            
            if ($stmt->execute()) {
                setcookie('remember_me', $selector . ':' . $token, $expira, '/');
                return true;
            }
            
            return false;
            
        } catch(Exception $e) {
            error_log("Error cookie recordar: " . $e->getMessage());
            return false;
        }
    }
    
    public function verificarRecordar() {
        if (!isset($_COOKIE['remember_me'])) {
            return false;
        }
        
        $cookie = $_COOKIE['remember_me'];
        if (!strpos($cookie, ':')) {
            return false;
        }
        
        list($selector, $token) = explode(':', $cookie);
        
        try {
            $query = "SELECT * FROM tokens_recordar 
                      WHERE selector = :selector AND expiracion > NOW()";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':selector', $selector);
            $stmt->execute();
            
            if ($stmt->rowCount() == 1) {
                $row = $stmt->fetch(PDO::FETCH_ASSOC);
                $hashed_token = hash('sha256', $token);
                
                if (hash_equals($row['token'], $hashed_token)) {
                    $this->loginConId($row['usuario_id']);
                    return true;
                }
            }
        } catch(Exception $e) {
            error_log("Error verificar recordar: " . $e->getMessage());
        }
        
        $this->eliminarCookieRecordar();
        return false;
    }
    
    private function loginConId($usuario_id) {
        try {
            $query = "SELECT id, nombre_usuario, email, es_admin 
                      FROM usuarios WHERE id = :id";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':id', $usuario_id);
            $stmt->execute();
            
            if ($stmt->rowCount() == 1) {
                $row = $stmt->fetch(PDO::FETCH_ASSOC);
                
                session_regenerate_id(true);
                
                $_SESSION['user_id'] = $row['id'];
                $_SESSION['username'] = $row['nombre_usuario'];
                $_SESSION['email'] = $row['email'];
                $_SESSION['es_admin'] = $row['es_admin'];
                
                $this->registrarSesionActiva($row['id']);
                $this->actualizarUltimoAcceso($row['id']);
            }
        } catch(Exception $e) {
            error_log("Error login con id: " . $e->getMessage());
        }
    }
    
    public function expulsarSesionInmediata($token_sesion, $usuario_id) {
        try {
            $query = "DELETE FROM sesiones_activas WHERE token_sesion = :token";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':token', $token_sesion);
            $stmt->execute();
            
            $query = "DELETE FROM tokens_recordar WHERE usuario_id = :usuario_id";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':usuario_id', $usuario_id);
            $stmt->execute();
            
            $query = "INSERT INTO sesiones_expulsadas (usuario_id, token_sesion, fecha_expulsion) 
                      VALUES (:usuario_id, :token, NOW())";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':usuario_id', $usuario_id);
            $stmt->bindValue(':token', $token_sesion);
            $stmt->execute();
            
            error_log("✅ Usuario $usuario_id expulsado - Sesión: $token_sesion");
            return true;
            
        } catch(Exception $e) {
            error_log("Error expulsar sesión: " . $e->getMessage());
            return false;
        }
    }
    
    private function limpiarExpulsionesViejas() {
        try {
            $query = "DELETE FROM sesiones_expulsadas WHERE fecha_expulsion < DATE_SUB(NOW(), INTERVAL 1 DAY)";
            $stmt = $this->conn->prepare($query);
            $stmt->execute();
        } catch(Exception $e) {
            error_log("Error limpiar expulsiones: " . $e->getMessage());
        }
    }
    
    public function estaAutenticado() {
        $this->limpiarExpulsionesViejas();
        
        if (!isset($_SESSION['user_id']) || !isset($_SESSION['session_token'])) {
            return $this->verificarRecordar();
        }
        
        try {
            $query = "SELECT id FROM sesiones_expulsadas 
                      WHERE token_sesion = :token AND usuario_id = :usuario_id";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':token', $_SESSION['session_token']);
            $stmt->bindValue(':usuario_id', $_SESSION['user_id']);
            $stmt->execute();
            
            if ($stmt->rowCount() > 0) {
                error_log("🚫 Sesión expulsada - Usuario: " . $_SESSION['user_id']);
                
                $query = "DELETE FROM sesiones_expulsadas WHERE token_sesion = :token";
                $stmt = $this->conn->prepare($query);
                $stmt->bindValue(':token', $_SESSION['session_token']);
                $stmt->execute();
                
                $this->logout();
                return false;
            }
        } catch(Exception $e) {
            error_log("Error verificar expulsión: " . $e->getMessage());
        }
        
        return true;
    }
    
    public function getUsuarioActual() {
        if ($this->estaAutenticado()) {
            return [
                'id' => $_SESSION['user_id'],
                'username' => $_SESSION['username'],
                'email' => $_SESSION['email'],
                'es_admin' => $_SESSION['es_admin']
            ];
        }
        return null;
    }
    
    public function logout() {
        if (isset($_SESSION['session_token'])) {
            try {
                $query = "DELETE FROM sesiones_activas WHERE token_sesion = :token";
                $stmt = $this->conn->prepare($query);
                $stmt->bindValue(':token', $_SESSION['session_token']);
                $stmt->execute();
            } catch(Exception $e) {
                error_log("Error logout: " . $e->getMessage());
            }
        }
        
        $_SESSION = array();
        
        if (isset($_COOKIE[session_name()])) {
            setcookie(session_name(), '', time() - 3600, '/');
        }
        
        session_destroy();
        $this->eliminarCookieRecordar();
    }
    
    private function eliminarCookieRecordar() {
        if (isset($_COOKIE['remember_me'])) {
            $cookie = $_COOKIE['remember_me'];
            if (strpos($cookie, ':')) {
                list($selector, $token) = explode(':', $cookie);
                
                try {
                    $query = "DELETE FROM tokens_recordar WHERE selector = :selector";
                    $stmt = $this->conn->prepare($query);
                    $stmt->bindValue(':selector', $selector);
                    $stmt->execute();
                } catch(Exception $e) {
                    error_log("Error eliminar token: " . $e->getMessage());
                }
            }
            
            setcookie('remember_me', '', time() - 3600, '/');
        }
    }
    
    private function actualizarUltimoAcceso($usuario_id) {
        try {
            $query = "UPDATE usuarios SET ultimo_acceso = CURRENT_TIMESTAMP WHERE id = :id";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':id', $usuario_id);
            $stmt->execute();
        } catch(Exception $e) {
            error_log("Error actualizar acceso: " . $e->getMessage());
        }
    }
    
    public function getSesionesActivas($usuario_id = null) {
        if ($usuario_id === null && $this->estaAutenticado()) {
            $usuario_id = $_SESSION['user_id'];
        }
        
        try {
            $query = "SELECT sa.*, u.nombre_usuario, u.email 
                      FROM sesiones_activas sa
                      JOIN usuarios u ON sa.usuario_id = u.id
                      WHERE sa.usuario_id = :usuario_id 
                      ORDER BY sa.ultima_actividad DESC";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':usuario_id', $usuario_id);
            $stmt->execute();
            
            return $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch(Exception $e) {
            error_log("Error get sesiones: " . $e->getMessage());
            return [];
        }
    }
    
    public function getTodasSesionesActivas() {
        try {
            $query = "SELECT sa.*, u.nombre_usuario, u.email, u.es_admin 
                      FROM sesiones_activas sa
                      JOIN usuarios u ON sa.usuario_id = u.id
                      ORDER BY u.nombre_usuario, sa.ultima_actividad DESC";
            $stmt = $this->conn->prepare($query);
            $stmt->execute();
            
            return $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch(Exception $e) {
            error_log("Error get todas sesiones: " . $e->getMessage());
            return [];
        }
    }
    
    public function cerrarSesionActiva($token_sesion) {
        try {
            $query = "DELETE FROM sesiones_activas WHERE token_sesion = :token";
            $stmt = $this->conn->prepare($query);
            $stmt->bindValue(':token', $token_sesion);
            return $stmt->execute();
        } catch(Exception $e) {
            error_log("Error cerrar sesion: " . $e->getMessage());
            return false;
        }
    }
    
    public function cerrarTodasSesionesExceptoActual() {
        if (isset($_SESSION['session_token'])) {
            try {
                $query = "DELETE FROM sesiones_activas 
                          WHERE usuario_id = :usuario_id 
                          AND token_sesion != :token_actual";
                $stmt = $this->conn->prepare($query);
                $stmt->bindValue(':usuario_id', $_SESSION['user_id']);
                $stmt->bindValue(':token_actual', $_SESSION['session_token']);
                return $stmt->execute();
            } catch(Exception $e) {
                error_log("Error cerrar todas: " . $e->getMessage());
                return false;
            }
        }
        return false;
    }
    
    public function esAdmin() {
        return isset($_SESSION['es_admin']) && $_SESSION['es_admin'] == true;
    }
}
?>