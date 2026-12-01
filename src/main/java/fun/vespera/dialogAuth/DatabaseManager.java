package fun.vespera.dialogAuth;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutorService;
import java.util.logging.Level;
import java.util.logging.Logger;

public class DatabaseManager {
    private final HikariDataSource dataSource;
    private final ExecutorService executor;
    private final String dbType;
    private final Logger logger;

    public DatabaseManager(String type, String host, int port, String database, String username, String password, String dataFolder, ExecutorService executor, Logger logger) throws SQLException {
        this.executor = executor;
        this.dbType = type.toLowerCase(Locale.ROOT);
        this.logger = logger;

        HikariConfig config = new HikariConfig();
        config.setConnectionTimeout(5000);
        config.setInitializationFailTimeout(5000);

        // dynamic DB management
        switch (dbType) {
            case "postgresql":
                config.setJdbcUrl("jdbc:postgresql://" + host + ":" + port + "/" + database);
                config.setUsername(username);
                config.setPassword(password);
                config.setDriverClassName("org.postgresql.Driver");
                break;
            case "mysql":
                config.setJdbcUrl("jdbc:mysql://" + host + ":" + port + "/" + database);
                config.setUsername(username);
                config.setPassword(password);
                config.setDriverClassName("com.mysql.cj.jdbc.Driver");
                break;
            // if picked db is h2, or there is no picked db - using h2 by default
            case "h2":
            default:
                config.setJdbcUrl("jdbc:h2:" + dataFolder + "/" + database + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE");
                config.setUsername(username.isEmpty() ? "sa" : username);
                config.setPassword(password.isEmpty() ? "" : password);
                config.setDriverClassName("org.h2.Driver");
                break;
        }

        config.addDataSourceProperty("cachePrepStmts", "true");
        config.addDataSourceProperty("prepStmtCacheSize", "250");
        config.addDataSourceProperty("prepStmtCacheSqlLimit", "2048");

        HikariDataSource ds = null;
        try {
            ds = new HikariDataSource(config);
            initSchema(ds);
            this.dataSource = ds;
        } catch (Exception e) {
            if (ds != null) {
                ds.close();
            }
            if (e instanceof SQLException sqlEx) {
                throw sqlEx;
            }
            throw new SQLException("Failed to initialize database pool", e);
        }
    }

    // creating tables and migrating indexes if needed
    private void initSchema(HikariDataSource ds) throws SQLException {
        try (Connection conn = ds.getConnection();
             Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE IF NOT EXISTS players (" +
                    "uuid VARCHAR(36) PRIMARY KEY, " +
                    "username VARCHAR(16) NOT NULL, " +
                    "username_lower VARCHAR(16), " +
                    "password_hash VARCHAR(255), " +
                    "last_ip VARCHAR(45), " +
                    "last_login TIMESTAMP, " +
                    "is_premium BOOLEAN DEFAULT FALSE)");

            // migrate old schema without username_lower
            if (!columnExists(conn, "players", "username_lower")) {
                stmt.execute("ALTER TABLE players ADD COLUMN username_lower VARCHAR(16)");
            }
            stmt.execute("UPDATE players SET username_lower = LOWER(username) WHERE username_lower IS NULL");

            if (!indexExists(conn, "players", "idx_players_username_lower")) {
                try {
                    stmt.execute("CREATE UNIQUE INDEX idx_players_username_lower ON players (username_lower)");
                } catch (SQLException uniqueEx) {
                    // fallback if legacy DB already contains duplicate case variants
                    logger.log(Level.WARNING, "Could not create unique index on username_lower (duplicates exist?), falling back to non-unique index", uniqueEx);
                    stmt.execute("CREATE INDEX idx_players_username_lower ON players (username_lower)");
                }
            }
        }
    }

    private boolean columnExists(Connection conn, String table, String column) throws SQLException {
        DatabaseMetaData meta = conn.getMetaData();
        try (ResultSet rs = meta.getColumns(conn.getCatalog(), null, null, null)) {
            while (rs.next()) {
                String tbl = rs.getString("TABLE_NAME");
                String col = rs.getString("COLUMN_NAME");
                if (tbl != null && col != null && tbl.equalsIgnoreCase(table) && col.equalsIgnoreCase(column)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean indexExists(Connection conn, String table, String indexName) throws SQLException {
        DatabaseMetaData meta = conn.getMetaData();
        for (String tableName : new String[]{table, table.toUpperCase(Locale.ROOT)}) {
            try (ResultSet rs = meta.getIndexInfo(conn.getCatalog(), null, tableName, false, false)) {
                while (rs.next()) {
                    String idx = rs.getString("INDEX_NAME");
                    if (idx != null && idx.equalsIgnoreCase(indexName)) {
                        return true;
                    }
                }
            } catch (SQLException ignored) {
                // some drivers reject missing case table names
            }
        }
        return false;
    }

    // closing database connection pool
    public void close() {
        if (dataSource != null) {
            dataSource.close();
        }
    }

    // getting player data by nickname (case-insensitive)
    public CompletableFuture<PlayerData> getPlayerData(String username) {
        String lower = username.toLowerCase(Locale.ROOT);
        return CompletableFuture.supplyAsync(() -> {
            String sql = "SELECT uuid, username, password_hash, last_ip, last_login, is_premium FROM players WHERE username_lower = ?";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, lower);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) {
                        return new PlayerData(
                                rs.getString("uuid"),
                                rs.getString("username"),
                                rs.getString("password_hash"),
                                rs.getString("last_ip"),
                                rs.getTimestamp("last_login"),
                                rs.getBoolean("is_premium")
                        );
                    }
                    return null;
                }
            } catch (SQLException e) {
                logger.log(Level.SEVERE, "Database error while loading player: " + username, e);
                throw new CompletionException(e);
            }
        }, executor);
    }

    // saving or updating player data
    public CompletableFuture<Void> savePlayer(PlayerData data) {
        String lower = data.username().toLowerCase(Locale.ROOT);
        return CompletableFuture.runAsync(() -> {
            String sql;
            if (dbType.equals("postgresql")) {
                sql = "INSERT INTO players (uuid, username, username_lower, password_hash, last_ip, last_login, is_premium) " +
                        "VALUES (?, ?, ?, ?, ?, ?, ?) " +
                        "ON CONFLICT (uuid) DO UPDATE SET " +
                        "username=EXCLUDED.username, username_lower=EXCLUDED.username_lower, " +
                        "password_hash=EXCLUDED.password_hash, last_ip=EXCLUDED.last_ip, " +
                        "last_login=EXCLUDED.last_login, is_premium=EXCLUDED.is_premium";
            } else {
                // for H2 & MySQL
                sql = "INSERT INTO players (uuid, username, username_lower, password_hash, last_ip, last_login, is_premium) " +
                        "VALUES (?, ?, ?, ?, ?, ?, ?) " +
                        "ON DUPLICATE KEY UPDATE " +
                        "username=VALUES(username), username_lower=VALUES(username_lower), " +
                        "password_hash=VALUES(password_hash), last_ip=VALUES(last_ip), " +
                        "last_login=VALUES(last_login), is_premium=VALUES(is_premium)";
            }

            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, data.uuid());
                stmt.setString(2, data.username());
                stmt.setString(3, lower);
                stmt.setString(4, data.passwordHash());
                stmt.setString(5, data.lastIp());
                stmt.setTimestamp(6, data.lastLogin());
                stmt.setBoolean(7, data.isPremium());
                stmt.executeUpdate();
            } catch (SQLException e) {
                logger.log(Level.SEVERE, "Database error while saving player: " + data.username(), e);
                throw new CompletionException(e);
            }
        }, executor);
    }

    // updating player's last_ip and last_login for session
    public CompletableFuture<Void> updateSession(String uuid, String ip, Timestamp lastLogin) {
        return CompletableFuture.runAsync(() -> {
            String sql = "UPDATE players SET last_ip = ?, last_login = ? WHERE uuid = ?";
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement(sql)) {
                stmt.setString(1, ip);
                stmt.setTimestamp(2, lastLogin);
                stmt.setString(3, uuid);
                stmt.executeUpdate();
            } catch (SQLException e) {
                logger.log(Level.SEVERE, "Database error while updating session for: " + uuid, e);
                throw new CompletionException(e);
            }
        }, executor);
    }

    // forcing to delete player from db (used for /forceunreg)
    public CompletableFuture<Boolean> deletePlayer(String username) {
        String lower = username.toLowerCase(Locale.ROOT);
        return CompletableFuture.supplyAsync(() -> {
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement stmt = conn.prepareStatement("DELETE FROM players WHERE username_lower = ?")) {
                stmt.setString(1, lower);
                return stmt.executeUpdate() > 0;
            } catch (SQLException e) {
                logger.log(Level.SEVERE, "Database error while deleting player: " + username, e);
                throw new CompletionException(e);
            }
        }, executor);
    }

    public record PlayerData(String uuid, String username, String passwordHash, String lastIp, Timestamp lastLogin, boolean isPremium) {}
}
