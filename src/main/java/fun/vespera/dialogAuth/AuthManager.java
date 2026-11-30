package fun.vespera.dialogAuth;

import com.destroystokyo.paper.event.player.PlayerConnectionCloseEvent;
import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.dialog.DialogResponseView;
import io.papermc.paper.event.connection.configuration.AsyncPlayerConnectionConfigureEvent;
import io.papermc.paper.event.player.PlayerCustomClickEvent;
import io.papermc.paper.registry.data.dialog.ActionButton;
import io.papermc.paper.registry.data.dialog.DialogBase;
import io.papermc.paper.registry.data.dialog.action.DialogAction;
import io.papermc.paper.registry.data.dialog.body.DialogBody;
import io.papermc.paper.registry.data.dialog.input.DialogInput;
import io.papermc.paper.registry.data.dialog.type.DialogType;
import net.kyori.adventure.audience.Audience;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.minimessage.MiniMessage;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.mindrot.jbcrypt.BCrypt;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;

@SuppressWarnings("UnstableApiUsage")
public class AuthManager implements Listener {
    private static final int BCRYPT_MAX_BYTES = 72;

    private final DialogAuth plugin;
    private final Map<UUID, CompletableFuture<AuthResult>> awaiting = new ConcurrentHashMap<>();
    private final Map<UUID, String> loginIps = new ConcurrentHashMap<>();

    private volatile Cache<String, AtomicInteger> failedAttempts;
    private volatile Cache<String, Long> bannedIps;

    private volatile Dialog cachedLoginDialog;
    private volatile Dialog cachedRegisterDialog;

    private static final Key LOGIN_KEY = Key.key("dialogauth:auth_login");
    private static final Key REGISTER_KEY = Key.key("dialogauth:auth_register");
    private final MiniMessage mm = MiniMessage.miniMessage();

    public AuthManager(DialogAuth plugin) {
        this.plugin = plugin;
        reload();
    }

    private enum AuthResult { SUCCESS, CANCEL, WRONG_PASSWORD, MISMATCH, TIMEOUT, TOO_SHORT, TOO_LONG, DB_ERROR, DISCONNECTED }

    public void reload() {
        rebuildCaches();
        rebuildDialogs();
    }

    private void rebuildCaches() {
        long banMinutes = Math.max(1, plugin.getConfig().getLong("security.ban_minutes", 15));
        this.failedAttempts = CacheBuilder.newBuilder()
                .maximumSize(50_000)
                .expireAfterWrite(banMinutes, TimeUnit.MINUTES)
                .build();
        this.bannedIps = CacheBuilder.newBuilder()
                .maximumSize(50_000)
                .expireAfterWrite(banMinutes, TimeUnit.MINUTES)
                .build();
    }

    public void rebuildDialogs() {
        int timeoutSeconds = plugin.getConfig().getInt("session.timeout_seconds", 60);
        String timeoutStr = String.valueOf(timeoutSeconds);

        // login dialog
        String loginTitle = cfg("messages.login_title", "<bold><gradient:#7b2cbf:#9d4edd>Login</gradient></bold>");
        String loginBody = cfg("messages.login_body", "Welcome back! Please enter your password to join the server.")
                .replace("{timeout}", timeoutStr);
        String passLabel = cfg("messages.pass_label", "Password");
        String loginBtnLabel = cfg("messages.loginbutton_label", "Login");
        int loginBtnWidth = plugin.getConfig().getInt("messages.loginbutton_width", 200);

        List<DialogBody> loginBodies = buildBodies(loginBody, timeoutStr);
        this.cachedLoginDialog = Dialog.create(builder -> builder.empty()
                .base(DialogBase.builder(mm.deserialize(loginTitle))
                        .canCloseWithEscape(false)
                        .body(loginBodies)
                        .inputs(List.of(DialogInput.text("password", mm.deserialize(passLabel).colorIfAbsent(NamedTextColor.GRAY))
                                .maxLength(64).width(200).build()))
                        .build())
                .type(DialogType.multiAction(List.of(
                        ActionButton.create(mm.deserialize(loginBtnLabel), null, loginBtnWidth, DialogAction.customClick(LOGIN_KEY, null))
                )).build())
        );

        // register dialog
        String regTitle = cfg("messages.register_title", "<bold><gradient:#06d6a0:#118ab2>Registration</gradient></bold>");
        String regBody = cfg("messages.register_body", "Welcome! Create a strong password to protect your account.")
                .replace("{timeout}", timeoutStr);
        String confirmPassLabel = cfg("messages.confirmpass_label", "Confirm Password");
        String regBtnLabel = cfg("messages.registerbutton_label", "Register");
        int regBtnWidth = plugin.getConfig().getInt("messages.registerbutton_width", 200);

        List<DialogBody> regBodies = buildBodies(regBody, timeoutStr);
        this.cachedRegisterDialog = Dialog.create(builder -> builder.empty()
                .base(DialogBase.builder(mm.deserialize(regTitle))
                        .canCloseWithEscape(false)
                        .body(regBodies)
                        .inputs(List.of(
                                DialogInput.text("password", mm.deserialize(passLabel).colorIfAbsent(NamedTextColor.GRAY)).maxLength(64).width(200).build(),
                                DialogInput.text("password_confirm", mm.deserialize(confirmPassLabel).colorIfAbsent(NamedTextColor.GRAY)).maxLength(64).width(200).build()
                        )).build())
                .type(DialogType.multiAction(List.of(
                        ActionButton.create(mm.deserialize(regBtnLabel), null, regBtnWidth, DialogAction.customClick(REGISTER_KEY, null))
                )).build())
        );
    }

    private List<DialogBody> buildBodies(String bodyText, String timeoutStr) {
        List<DialogBody> bodies = new ArrayList<>();
        bodies.add(DialogBody.plainMessage(mm.deserialize(bodyText)));
        String timerLine = plugin.getConfig().getString("messages.timer_line", "");
        if (timerLine != null && !timerLine.isEmpty()) {
            bodies.add(DialogBody.plainMessage(mm.deserialize(timerLine.replace("{timeout}", timeoutStr))));
        }
        return bodies;
    }

    private String cfg(String path, String def) {
        return plugin.getConfig().getString(path, def);
    }

    private boolean isDomainMatched(String domain, List<String> rules) {
        if (domain.isEmpty()) {
            return false;
        }
        for (String rule : rules) {
            if (rule == null) continue;
            String normalized = rule.trim().toLowerCase(Locale.ROOT);
            if (normalized.isEmpty()) continue;
            if (domain.equals(normalized) || domain.endsWith("." + normalized)) {
                return true;
            }
        }
        return false;
    }

    @EventHandler
    public void onPlayerConfigure(AsyncPlayerConnectionConfigureEvent event) {
        PlayerConfigurationConnection connection = event.getConnection();
        UUID uuid = connection.getProfile().getId();
        String username = connection.getProfile().getName();

        String ip = plugin.getAndRemovePendingIp(username);
        if (ip == null) {
            ip = ((InetSocketAddress) connection.getAddress()).getAddress().getHostAddress();
        }
        loginIps.put(uuid, ip);

        InetSocketAddress virtualHost = connection.getVirtualHost();
        String domain = (virtualHost != null) ? virtualHost.getHostString().toLowerCase(Locale.ROOT) : "";

        List<String> noBanDomains = plugin.getConfig().getStringList("security.no_ban_domains");
        boolean bansEnabledForDomain = !isDomainMatched(domain, noBanDomains);

        if (bansEnabledForDomain && isIpBanned(ip)) {
            loginIps.remove(uuid);
            connection.disconnect(mm.deserialize(cfg("messages.ip_banned", "<red>Your IP is temporarily banned.")));
            return;
        }

        DatabaseManager.PlayerData data;
        try {
            data = plugin.getDb().getPlayerData(username).join();
        } catch (Exception e) {
            plugin.getLogger().log(Level.SEVERE, "Failed to load player data during configure for " + username, e);
            loginIps.remove(uuid);
            connection.disconnect(mm.deserialize(cfg("messages.database_error", "<red>Internal database error. Please try again later.")));
            return;
        }

        if (data != null) {
            if (data.isPremium()) {
                loginIps.remove(uuid);
                return;
            }

            List<String> disabledSessionDomains = plugin.getConfig().getStringList("session.disabled_domains");
            boolean sessionsEnabledForDomain = !isDomainMatched(domain, disabledSessionDomains);

            if (sessionsEnabledForDomain && ip.equals(data.lastIp()) && data.lastLogin() != null) {
                long diff = System.currentTimeMillis() - data.lastLogin().getTime();
                if (diff < TimeUnit.MINUTES.toMillis(plugin.getConfig().getLong("session.duration_minutes", 60))) {
                    plugin.getDb().updateSession(data.uuid(), ip, new Timestamp(System.currentTimeMillis()));
                    loginIps.remove(uuid);
                    return;
                }
            }

            handleDialogSession(connection, cachedLoginDialog, ip, domain);
        } else {
            handleDialogSession(connection, cachedRegisterDialog, ip, domain);
        }
    }

    @EventHandler
    public void onConnectionClose(PlayerConnectionCloseEvent event) {
        UUID uuid = event.getPlayerUniqueId();
        CompletableFuture<AuthResult> future = awaiting.remove(uuid);
        loginIps.remove(uuid);
        if (future != null && !future.isDone()) {
            future.complete(AuthResult.DISCONNECTED);
        }
    }

    private void handleDialogSession(PlayerConfigurationConnection connection, Dialog dialog, String ip, String domain) {
        Audience audience = connection.getAudience();
        UUID uuid = connection.getProfile().getId();

        CompletableFuture<AuthResult> future = new CompletableFuture<>();
        awaiting.put(uuid, future);

        int timeoutSeconds = plugin.getConfig().getInt("session.timeout_seconds", 60);
        future.completeOnTimeout(AuthResult.TIMEOUT, timeoutSeconds, TimeUnit.SECONDS);

        audience.showDialog(dialog);

        AuthResult result = future.join();
        awaiting.remove(uuid);
        loginIps.remove(uuid);

        if (result == AuthResult.DISCONNECTED) {
            return;
        }

        audience.closeDialog();

        switch (result) {
            case SUCCESS -> failedAttempts.invalidate(ip);
            case TIMEOUT -> connection.disconnect(mm.deserialize(cfg("messages.timeout", "<red>Authentication timed out!")));
            case CANCEL -> connection.disconnect(mm.deserialize(cfg("messages.missing_password", "<red>You didn't fill in all password fields.")));
            case MISMATCH -> connection.disconnect(mm.deserialize(cfg("messages.mismatch_password", "<red>Passwords do not match!")));
            case TOO_SHORT -> {
                int minLength = plugin.getConfig().getInt("security.min_length", 6);
                String shortMsg = cfg("messages.password_too_short", "<red>Password is too short! Minimum length: <yellow>{min}</yellow> characters.")
                        .replace("{min}", String.valueOf(minLength));
                connection.disconnect(mm.deserialize(shortMsg));
            }
            case TOO_LONG -> connection.disconnect(mm.deserialize(cfg("messages.password_too_long", "<red>Password is too long! Maximum length is 72 bytes.")));
            case DB_ERROR -> connection.disconnect(mm.deserialize(cfg("messages.database_error", "<red>Internal database error. Please try again later.")));
            case WRONG_PASSWORD -> {
                handleFailedAttempt(ip, domain);
                connection.disconnect(mm.deserialize(cfg("messages.wrong_password", "<red>Incorrect password!")));
            }
            case DISCONNECTED -> {}
        }
    }

    @EventHandler
    public void onClick(PlayerCustomClickEvent event) {
        if (!(event.getCommonConnection() instanceof PlayerConfigurationConnection cfg)) return;

        Key id = event.getIdentifier();
        if (!id.equals(LOGIN_KEY) && !id.equals(REGISTER_KEY)) return;

        UUID uuid = cfg.getProfile().getId();
        String username = cfg.getProfile().getName();
        String ip = loginIps.getOrDefault(uuid, ((InetSocketAddress) cfg.getAddress()).getAddress().getHostAddress());

        CompletableFuture<AuthResult> future = awaiting.get(uuid);
        if (future == null || future.isDone()) return;

        DialogResponseView view = event.getDialogResponseView();
        if (view == null) {
            future.complete(AuthResult.CANCEL);
            return;
        }

        String password = view.getText("password");
        if (password == null || password.isEmpty()) {
            future.complete(AuthResult.CANCEL);
            return;
        }
        if (password.length() > 64 || password.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            future.complete(AuthResult.TOO_LONG);
            return;
        }

        int rounds = plugin.getConfig().getInt("security.bcrypt_rounds", 10);
        int minLength = plugin.getConfig().getInt("security.min_length", 6);

        if (id.equals(REGISTER_KEY)) {
            if (password.length() < minLength) {
                future.complete(AuthResult.TOO_SHORT);
                return;
            }

            String passwordConfirm = view.getText("password_confirm");
            if (passwordConfirm == null || !password.equals(passwordConfirm)) {
                future.complete(AuthResult.MISMATCH);
                return;
            }

            CompletableFuture.supplyAsync(() -> BCrypt.hashpw(password, BCrypt.gensalt(rounds)), plugin.getAsyncExecutor())
                    .thenCompose(hash -> {
                        DatabaseManager.PlayerData newData = new DatabaseManager.PlayerData(
                                uuid.toString(), username, hash, ip,
                                new Timestamp(System.currentTimeMillis()), false);
                        return plugin.getDb().savePlayer(newData);
                    })
                    .whenComplete((v, ex) -> {
                        if (ex != null) {
                            plugin.getLogger().log(Level.SEVERE, "Error during registration for " + username, ex);
                            future.complete(AuthResult.DB_ERROR);
                        } else {
                            future.complete(AuthResult.SUCCESS);
                        }
                    });
        } else if (id.equals(LOGIN_KEY)) {
            plugin.getDb().getPlayerData(username)
                    .thenComposeAsync(data -> {
                        if (data == null || data.passwordHash() == null || !BCrypt.checkpw(password, data.passwordHash())) {
                            return CompletableFuture.completedFuture(AuthResult.WRONG_PASSWORD);
                        }
                        return plugin.getDb().updateSession(data.uuid(), ip, new Timestamp(System.currentTimeMillis()))
                                .thenApply(v -> AuthResult.SUCCESS);
                    }, plugin.getAsyncExecutor())
                    .whenComplete((res, ex) -> {
                        if (ex != null) {
                            plugin.getLogger().log(Level.SEVERE, "Error during login for " + username, ex);
                            future.complete(AuthResult.DB_ERROR);
                        } else {
                            future.complete(res);
                        }
                    });
        }
    }

    private void handleFailedAttempt(String ip, String domain) {
        List<String> noBanDomains = plugin.getConfig().getStringList("security.no_ban_domains");
        if (isDomainMatched(domain, noBanDomains)) {
            return;
        }

        int maxAttempts = plugin.getConfig().getInt("security.max_attempts", 3);
        long banMinutes = Math.max(1, plugin.getConfig().getLong("security.ban_minutes", 15));

        try {
            int attempts = failedAttempts.get(ip, () -> new AtomicInteger(0)).incrementAndGet();
            if (attempts >= maxAttempts) {
                bannedIps.put(ip, System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(banMinutes));
                failedAttempts.invalidate(ip);
            }
        } catch (Exception e) {
            plugin.getLogger().log(Level.WARNING, "Failed to record brute-force attempt for " + ip, e);
        }
    }

    private boolean isIpBanned(String ip) {
        Long unbanTime = bannedIps.getIfPresent(ip);
        if (unbanTime != null) {
            if (System.currentTimeMillis() > unbanTime) {
                bannedIps.invalidate(ip);
                return false;
            }
            return true;
        }
        return false;
    }
}
