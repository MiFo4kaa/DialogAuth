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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;

@SuppressWarnings("UnstableApiUsage")
public class AuthManager implements Listener {
    private static final int BCRYPT_MAX_BYTES = 72;

    private final DialogAuth plugin;
    private final Map<UUID, PendingSession> awaiting = new ConcurrentHashMap<>();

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

    private enum AuthResult { SUCCESS, TIMEOUT, IP_BANNED, DB_ERROR, DISCONNECTED }

    private static final class PendingSession {
        final PlayerConfigurationConnection connection;
        final boolean isRegister;
        final String ip;
        final String domain;
        final long deadlineMillis;
        final CompletableFuture<AuthResult> terminalFuture = new CompletableFuture<>();
        final AtomicBoolean processing = new AtomicBoolean(false);

        PendingSession(PlayerConfigurationConnection connection, boolean isRegister, String ip, String domain, long deadlineMillis) {
            this.connection = connection;
            this.isRegister = isRegister;
            this.ip = ip;
            this.domain = domain;
            this.deadlineMillis = deadlineMillis;
        }
    }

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
        long timeoutSeconds = plugin.getConfig().getLong("session.timeout_seconds", 60);
        this.cachedLoginDialog = buildAuthDialog(false, null, timeoutSeconds);
        this.cachedRegisterDialog = buildAuthDialog(true, null, timeoutSeconds);
    }

    private String applyTimeoutPlaceholders(String text, String timeoutStr) {
        return text.replace("{timeout}", timeoutStr).replace("{time}", timeoutStr);
    }

    private Dialog buildAuthDialog(boolean isRegister, String errorMessage, long remainingSeconds) {
        String timeoutStr = String.valueOf(Math.max(1, remainingSeconds));
        String passLabel = cfg("messages.pass_label", "Password");

        if (!isRegister) {
            String loginTitle = cfg("messages.login_title", "<bold><gradient:#7b2cbf:#9d4edd>Login</gradient></bold>");
            String loginBody = applyTimeoutPlaceholders(
                    cfg("messages.login_body", "Welcome back! Please enter your password to join the server."),
                    timeoutStr
            );
            String loginBtnLabel = cfg("messages.loginbutton_label", "Login");
            int loginBtnWidth = plugin.getConfig().getInt("messages.loginbutton_width", 200);

            return Dialog.create(builder -> builder.empty()
                    .base(DialogBase.builder(mm.deserialize(loginTitle))
                            .canCloseWithEscape(false)
                            .afterAction(DialogBase.DialogAfterAction.CLOSE)
                            .body(buildBodies(loginBody, errorMessage, timeoutStr))
                            .inputs(List.of(DialogInput.text("password", mm.deserialize(passLabel).colorIfAbsent(NamedTextColor.GRAY))
                                    .maxLength(64).width(200).build()))
                            .build())
                    .type(DialogType.multiAction(List.of(
                            ActionButton.create(mm.deserialize(loginBtnLabel), null, loginBtnWidth, DialogAction.customClick(LOGIN_KEY, null))
                    )).build())
            );
        }

        String regTitle = cfg("messages.register_title", "<bold><gradient:#06d6a0:#118ab2>Registration</gradient></bold>");
        String regBody = applyTimeoutPlaceholders(
                cfg("messages.register_body", "Welcome! Create a strong password to protect your account."),
                timeoutStr
        );
        String confirmPassLabel = cfg("messages.confirmpass_label", "Confirm Password");
        String regBtnLabel = cfg("messages.registerbutton_label", "Register");
        int regBtnWidth = plugin.getConfig().getInt("messages.registerbutton_width", 200);

        return Dialog.create(builder -> builder.empty()
                .base(DialogBase.builder(mm.deserialize(regTitle))
                        .canCloseWithEscape(false)
                        .afterAction(DialogBase.DialogAfterAction.CLOSE)
                        .body(buildBodies(regBody, errorMessage, timeoutStr))
                        .inputs(List.of(
                                DialogInput.text("password", mm.deserialize(passLabel).colorIfAbsent(NamedTextColor.GRAY)).maxLength(64).width(200).build(),
                                DialogInput.text("password_confirm", mm.deserialize(confirmPassLabel).colorIfAbsent(NamedTextColor.GRAY)).maxLength(64).width(200).build()
                        )).build())
                .type(DialogType.multiAction(List.of(
                        ActionButton.create(mm.deserialize(regBtnLabel), null, regBtnWidth, DialogAction.customClick(REGISTER_KEY, null))
                )).build())
        );
    }

    private List<DialogBody> buildBodies(String bodyText, String errorMessage, String timeoutStr) {
        List<DialogBody> bodies = new ArrayList<>();
        bodies.add(DialogBody.plainMessage(mm.deserialize(bodyText)));
        String timerLine = plugin.getConfig().getString("messages.timer_line", "<gray>Time remaining: <yellow>{timeout}s</yellow>");
        if (timerLine != null && !timerLine.isEmpty()) {
            bodies.add(DialogBody.plainMessage(mm.deserialize(applyTimeoutPlaceholders(timerLine, timeoutStr))));
        }
        if (errorMessage != null && !errorMessage.isEmpty()) {
            bodies.add(DialogBody.plainMessage(mm.deserialize(errorMessage)));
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

        InetSocketAddress virtualHost = connection.getVirtualHost();
        String domain = (virtualHost != null) ? virtualHost.getHostString().toLowerCase(Locale.ROOT) : "";

        List<String> noBanDomains = plugin.getConfig().getStringList("security.no_ban_domains");
        boolean bansEnabledForDomain = !isDomainMatched(domain, noBanDomains);

        if (bansEnabledForDomain && isIpBanned(ip)) {
            connection.disconnect(mm.deserialize(cfg("messages.ip_banned", "<red>Your IP is temporarily banned.")));
            return;
        }

        DatabaseManager.PlayerData data;
        try {
            data = plugin.getDb().getPlayerData(username).join();
        } catch (Exception e) {
            plugin.getLogger().log(Level.SEVERE, "Failed to load player data during configure for " + username, e);
            connection.disconnect(mm.deserialize(cfg("messages.database_error", "<red>Internal database error. Please try again later.")));
            return;
        }

        if (data != null) {
            if (data.isPremium()) {
                return;
            }

            List<String> disabledSessionDomains = plugin.getConfig().getStringList("session.disabled_domains");
            boolean sessionsEnabledForDomain = !isDomainMatched(domain, disabledSessionDomains);

            if (sessionsEnabledForDomain && ip.equals(data.lastIp()) && data.lastLogin() != null) {
                long diff = System.currentTimeMillis() - data.lastLogin().getTime();
                if (diff < TimeUnit.MINUTES.toMillis(plugin.getConfig().getLong("session.duration_minutes", 60))) {
                    plugin.getDb().updateSession(data.uuid(), ip, new Timestamp(System.currentTimeMillis()));
                    return;
                }
            }

            handleDialogSession(connection, false, ip, domain);
        } else {
            handleDialogSession(connection, true, ip, domain);
        }
    }

    @EventHandler
    public void onConnectionClose(PlayerConnectionCloseEvent event) {
        UUID uuid = event.getPlayerUniqueId();
        PendingSession session = awaiting.remove(uuid);
        if (session != null && !session.terminalFuture.isDone()) {
            session.terminalFuture.complete(AuthResult.DISCONNECTED);
        }
    }

    private void handleDialogSession(PlayerConfigurationConnection connection, boolean isRegister, String ip, String domain) {
        Audience audience = connection.getAudience();
        UUID uuid = connection.getProfile().getId();

        int timeoutSeconds = plugin.getConfig().getInt("session.timeout_seconds", 60);
        long deadline = System.currentTimeMillis() + TimeUnit.SECONDS.toMillis(timeoutSeconds);

        PendingSession session = new PendingSession(connection, isRegister, ip, domain, deadline);
        awaiting.put(uuid, session);

        session.terminalFuture.completeOnTimeout(AuthResult.TIMEOUT, timeoutSeconds, TimeUnit.SECONDS);
        audience.showDialog(isRegister ? cachedRegisterDialog : cachedLoginDialog);

        // stays blocked here keeping player in configuration state across retries
        AuthResult result = session.terminalFuture.join();
        awaiting.remove(uuid);

        if (result == AuthResult.DISCONNECTED) {
            return;
        }

        if (result == AuthResult.SUCCESS || result == AuthResult.TIMEOUT) {
            audience.closeDialog();
        }

        switch (result) {
            case SUCCESS -> failedAttempts.invalidate(ip);
            case TIMEOUT -> connection.disconnect(mm.deserialize(cfg("messages.timeout", "<red>Authentication timed out!")));
            case IP_BANNED -> connection.disconnect(mm.deserialize(cfg("messages.ip_banned", "<red>Your IP is temporarily banned.")));
            case DB_ERROR -> connection.disconnect(mm.deserialize(cfg("messages.database_error", "<red>Internal database error. Please try again later.")));
            case DISCONNECTED -> {}
        }
    }

    private void handleValidationError(PendingSession session, String baseErrorMessage) {
        if (session.isRegister && plugin.getConfig().getBoolean("security.ban_on_register_fail", true)) {
            int remaining = handleFailedAttempt(session.ip, session.domain);
            if (remaining == 0) {
                session.terminalFuture.complete(AuthResult.IP_BANNED);
                return;
            }
            if (remaining > 0) {
                String attemptsLine = cfg("messages.register_attempts_left", "<gray>Attempts left: <yellow>{attempts}</yellow>");
                if (!attemptsLine.isEmpty()) {
                    retryWithError(session, baseErrorMessage + "\n" + attemptsLine.replace("{attempts}", String.valueOf(remaining)));
                    return;
                }
            }
        }
        retryWithError(session, baseErrorMessage);
    }

    private void retryWithError(PendingSession session, String errorMessage) {
        if (session.terminalFuture.isDone()) {
            return;
        }
        long remainingSeconds = TimeUnit.MILLISECONDS.toSeconds(session.deadlineMillis - System.currentTimeMillis());
        if (remainingSeconds <= 0) {
            session.terminalFuture.complete(AuthResult.TIMEOUT);
            return;
        }
        Dialog retryDialog = buildAuthDialog(session.isRegister, errorMessage, remainingSeconds);
        session.connection.getAudience().showDialog(retryDialog);
        session.processing.set(false);
    }

    @EventHandler
    public void onClick(PlayerCustomClickEvent event) {
        if (!(event.getCommonConnection() instanceof PlayerConfigurationConnection cfg)) return;

        Key id = event.getIdentifier();
        if (!id.equals(LOGIN_KEY) && !id.equals(REGISTER_KEY)) return;

        UUID uuid = cfg.getProfile().getId();
        String username = cfg.getProfile().getName();

        PendingSession session = awaiting.get(uuid);
        if (session == null || session.terminalFuture.isDone()) return;
        if (!session.processing.compareAndSet(false, true)) return;

        DialogResponseView view = event.getDialogResponseView();
        if (view == null) {
            handleValidationError(session, cfg("messages.missing_password", "<red>You didn't fill in all password fields."));
            return;
        }

        String password = view.getText("password");
        if (password == null || password.isEmpty()) {
            handleValidationError(session, cfg("messages.missing_password", "<red>You didn't fill in all password fields."));
            return;
        }
        if (password.length() > 64 || password.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            handleValidationError(session, cfg("messages.password_too_long", "<red>Password is too long! Maximum length is 72 bytes."));
            return;
        }

        int rounds = plugin.getConfig().getInt("security.bcrypt_rounds", 10);
        int minLength = plugin.getConfig().getInt("security.min_length", 6);

        if (id.equals(REGISTER_KEY)) {
            if (password.length() < minLength) {
                String shortMsg = cfg("messages.password_too_short", "<red>Password is too short! Minimum length: <yellow>{min}</yellow> characters.")
                        .replace("{min}", String.valueOf(minLength));
                handleValidationError(session, shortMsg);
                return;
            }

            String passwordConfirm = view.getText("password_confirm");
            if (passwordConfirm == null || !password.equals(passwordConfirm)) {
                handleValidationError(session, cfg("messages.mismatch_password", "<red>Passwords do not match! Please try again."));
                return;
            }

            CompletableFuture.supplyAsync(() -> BCrypt.hashpw(password, BCrypt.gensalt(rounds)), plugin.getAsyncExecutor())
                    .thenCompose(hash -> {
                        DatabaseManager.PlayerData newData = new DatabaseManager.PlayerData(
                                uuid.toString(), username, hash, session.ip,
                                new Timestamp(System.currentTimeMillis()), false);
                        return plugin.getDb().savePlayer(newData);
                    })
                    .whenComplete((v, ex) -> {
                        if (ex != null) {
                            plugin.getLogger().log(Level.SEVERE, "Error during registration for " + username, ex);
                            session.terminalFuture.complete(AuthResult.DB_ERROR);
                        } else {
                            session.terminalFuture.complete(AuthResult.SUCCESS);
                        }
                    });
        } else if (id.equals(LOGIN_KEY)) {
            plugin.getDb().getPlayerData(username)
                    .thenComposeAsync(data -> {
                        if (data == null || data.passwordHash() == null || !BCrypt.checkpw(password, data.passwordHash())) {
                            return CompletableFuture.completedFuture(false);
                        }
                        return plugin.getDb().updateSession(data.uuid(), session.ip, new Timestamp(System.currentTimeMillis()))
                                .thenApply(v -> true);
                    }, plugin.getAsyncExecutor())
                    .whenComplete((success, ex) -> {
                        if (ex != null) {
                            plugin.getLogger().log(Level.SEVERE, "Error during login for " + username, ex);
                            session.terminalFuture.complete(AuthResult.DB_ERROR);
                        } else if (Boolean.TRUE.equals(success)) {
                            session.terminalFuture.complete(AuthResult.SUCCESS);
                        } else {
                            int remaining = handleFailedAttempt(session.ip, session.domain);
                            if (remaining == 0) {
                                session.terminalFuture.complete(AuthResult.IP_BANNED);
                            } else if (remaining > 0) {
                                String msg = cfg("messages.wrong_password_attempts", "<red>Incorrect password! Attempts left: <yellow>{attempts}</yellow>")
                                        .replace("{attempts}", String.valueOf(remaining));
                                retryWithError(session, msg);
                            } else {
                                retryWithError(session, cfg("messages.wrong_password", "<red>Incorrect password!"));
                            }
                        }
                    });
        }
    }

    // returns remaining attempts (>0), 0 if banned now, or -1 if bans disabled for domain
    private int handleFailedAttempt(String ip, String domain) {
        List<String> noBanDomains = plugin.getConfig().getStringList("security.no_ban_domains");
        if (isDomainMatched(domain, noBanDomains)) {
            return -1;
        }

        int maxAttempts = plugin.getConfig().getInt("security.max_attempts", 3);
        long banMinutes = Math.max(1, plugin.getConfig().getLong("security.ban_minutes", 15));

        try {
            int attempts = failedAttempts.get(ip, () -> new AtomicInteger(0)).incrementAndGet();
            if (attempts >= maxAttempts) {
                bannedIps.put(ip, System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(banMinutes));
                failedAttempts.invalidate(ip);
                return 0;
            }
            return maxAttempts - attempts;
        } catch (Exception e) {
            plugin.getLogger().log(Level.WARNING, "Failed to record brute-force attempt for " + ip, e);
            return -1;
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
