# TO-DO LIST
### Corregir parte 1
- [x] Abrir el archivo descifrado con la aplicación predeterminada (con confirmación)
- [x] Añadir un glosario de claves: clave de archivo/datos, clave privada y contraseña de inicio de sesión
- [x] Explicar matemáticamente el proceso de cifrado y descifrado

### Segunda parte
- [x] Añadir API para registro, autenticación y almacenamiento remoto de archivos cifrados
- [x] Permitir cifrar y descifrar archivos asociados a cada usuario autenticado
- [x] Compartir archivos envolviendo la clave AES con la clave pública del destinatario
- [x] Permitir desarrollo local con SQLite y configurar MariaDB/MySQL para el servidor
- [x] Exigir TOTP como segundo factor y entregar códigos de recuperación de un solo uso
- [ ] Desplegar la API en `magocloud.ddns.net` con MariaDB, HTTPS y proxy inverso
- [ ] Actualizar la memoria con diagramas de arquitectura y de los flujos seguros
