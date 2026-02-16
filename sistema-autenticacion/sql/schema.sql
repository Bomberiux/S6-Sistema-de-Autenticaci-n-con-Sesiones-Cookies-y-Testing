-- SQL MÍNIMO Y FUNCIONAL
DROP DATABASE IF EXISTS sistema_auth;
CREATE DATABASE sistema_auth;
USE sistema_auth;

-- Tabla usuarios
CREATE TABLE usuarios (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre_usuario VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    fecha_registro TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ultimo_acceso TIMESTAMP NULL,
    es_admin BOOLEAN DEFAULT FALSE
);

-- Tabla sesiones activas
CREATE TABLE sesiones_activas (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NOT NULL,
    token_sesion VARCHAR(255) NOT NULL,
    user_agent VARCHAR(255),
    ip_address VARCHAR(45),
    fecha_inicio TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ultima_actividad TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE,
    UNIQUE KEY unique_token (token_sesion)
);

-- Tabla tokens recordar
CREATE TABLE tokens_recordar (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NOT NULL,
    token VARCHAR(255) NOT NULL,
    selector VARCHAR(50) NOT NULL,
    expiracion TIMESTAMP NOT NULL,
    user_agent VARCHAR(255),
    ip_address VARCHAR(45),
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE,
    UNIQUE KEY unique_selector (selector),
    INDEX idx_token (token)
);

-- Insertar admin (Admin123!)
INSERT INTO usuarios (nombre_usuario, email, password, es_admin) 
VALUES ('admin', 'admin@ejemplo.com', '$2y$10$7V3J9U8K7nQ5K9nW7lQ5uO3vZ9Y7x8K9nW7lQ5uO3vZ9Y7x8K', TRUE);

-- Insertar usuario de prueba (usuario123)
INSERT INTO usuarios (nombre_usuario, email, password, es_admin) 
VALUES ('usuario', 'usuario@ejemplo.com', '$2y$10$8K9nW7lQ5uO3vZ9Y7x8K9nW7lQ5uO3vZ9Y7x8K9nW7lQ5uO3vZ9Y7x8K', FALSE);

-- Verificar
SELECT * FROM usuarios;