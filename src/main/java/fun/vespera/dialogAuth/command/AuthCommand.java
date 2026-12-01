package fun.vespera.dialogAuth.command;

import fun.vespera.dialogAuth.DatabaseManager;
import fun.vespera.dialogAuth.DialogAuth;
import io.papermc.paper.connection.PlayerGameConnection;
import io.papermc.paper.dialog.Dialog;
import io.papermc.paper.dialog.DialogResponseView;
import io.papermc.paper.event.player.PlayerCustomClickEvent;
import io.papermc.paper.registry.data.dialog.ActionButton;
import io.papermc.paper.registry.data.dialog.DialogBase;
import io.papermc.paper.registry.data.dialog.action.DialogAction;
import io.papermc.paper.registry.data.dialog.body.DialogBody;
import io.papermc.paper.registry.data.dialog.input.DialogInput;
import io.papermc.paper.registry.data.dialog.type.DialogType;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.minimessage.MiniMessage;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.plugin.messaging.PluginMessageListener;
import org.jetbrains.annotations.NotNull;
import org.mindrot.jbcrypt.BCrypt;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Level;

@SuppressWarnings("UnstableApiUsage")
public class AuthCommand implements CommandExecutor, Listener, PluginMessageListener {
    private static final int BCRYPT_MAX_BYTES = 72;

    private final DialogAuth plugin;
    private final MiniMessage mm = MiniMessage.miniMessage();

    private static final Key CHANGE_PASS_KEY = Key.key("dialogauth:auth_changepass");
    private static final Key LICENSE_LINK_KEY = Key.key("dialogauth:license_link");
    private static final Key LICENSE_UNLINK_KEY = Key.key("dialogauth:license_unlink");
    private static final Key LICENSE_CANCEL_KEY = Key.key("dialogauth:license_cancel");

    private volatile Dialog cachedChangePassDialog;
    private volatile Dialog cachedLicenseLinkDialog;
    private volatile Dialog cachedLicenseUnlinkDialog;

    public AuthCommand(DialogAuth plugin) {
        this.plugin = plugin;
        rebuildDialogs();
    }

    public void rebuildDialogs() {
        // change password dialog
        String cpTitle = cfg("messages.changepass_title", "<bold><gradient:#fca311:#e5e5e5>Change Password</gradient></bold>");
        String cpBody = cfg("messages.changepass_body", "Fill out the form below to update your account password.");
        String oldLabel = cfg("messages.changepass_old_label", "Current Password");
        String newLabel = cfg("messages.changepass_new_label", "New Password");
        String cpBtnLabel = cfg("messages.changepassbutton_label", "Submit");
        int cpBtnWidth = plugin.getConfig().getInt("messages.changepassbutton_width", 200);

        this.cachedChangePassDialog = Dialog.create(builder -> builder.empty()
                .base(DialogBase.builder(mm.deserialize(cpTitle))
                        .body(List.of(DialogBody.plainMessage(mm.deserialize(cpBody))))
                        .inputs(List.of(
                                DialogInput.text("old_password", mm.deserialize(oldLabel).colorIfAbsent(NamedTextColor.GRAY)).maxLength(64).width(200).build(),
                                DialogInput.text("new_password", mm.deserialize(newLabel).colorIfAbsent(NamedTextColor.GRAY)).maxLength(64).width(200).build()
                        )).build())
                .type(DialogType.multiAction(List.of(
                        ActionButton.create(mm.deserialize(cpBtnLabel), null, cpBtnWidth, DialogAction.customClick(CHANGE_PASS_KEY, null))
                )).build())
        );

        String licPassLabel = cfg("messages.license_password_label", "Current Password");
        String licCancelLabel = cfg("messages.license_cancel_button_label", "Cancel");
        int licCancelWidth = plugin.getConfig().getInt("messages.license_cancel_button_width", 100);

        // link license dialog
        String linkTitle = cfg("messages.license_link_title", "<bold><gradient:#06d6a0:#118ab2>Link License</gradient></bold>");
        String linkBody = cfg("messages.license_link_body", "Enter your current password to enable premium auto-login.");
        String linkBtnLabel = cfg("messages.license_link_button_label", "Link License");
        int linkBtnWidth = plugin.getConfig().getInt("messages.license_link_button_width", 150);

        this.cachedLicenseLinkDialog = Dialog.create(builder -> builder.empty()
                .base(DialogBase.builder(mm.deserialize(linkTitle))
                        .body(List.of(DialogBody.plainMessage(mm.deserialize(linkBody))))
                        .inputs(List.of(
                                DialogInput.text("password", mm.deserialize(licPassLabel).colorIfAbsent(NamedTextColor.GRAY)).maxLength(64).width(200).build()
                        )).build())
                .type(DialogType.multiAction(List.of(
                        ActionButton.create(mm.deserialize(linkBtnLabel), null, linkBtnWidth, DialogAction.customClick(LICENSE_LINK_KEY, null)),
                        ActionButton.create(mm.deserialize(licCancelLabel), null, licCancelWidth, DialogAction.customClick(LICENSE_CANCEL_KEY, null))
                )).build())
        );

        // unlink license dialog
        String unlinkTitle = cfg("messages.license_unlink_title", "<bold><gradient:#fca311:#e5e5e5>Unlink License</gradient></bold>");
        String unlinkBody = cfg("messages.license_unlink_body", "Enter your current password to disable premium auto-login.");
        String unlinkBtnLabel = cfg("messages.license_unlink_button_label", "Unlink License");
        int unlinkBtnWidth = plugin.getConfig().getInt("messages.license_unlink_button_width", 150);

        this.cachedLicenseUnlinkDialog = Dialog.create(builder -> builder.empty()
                .base(DialogBase.builder(mm.deserialize(unlinkTitle))
                        .body(List.of(DialogBody.plainMessage(mm.deserialize(unlinkBody))))
                        .inputs(List.of(
                                DialogInput.text("password", mm.deserialize(licPassLabel).colorIfAbsent(NamedTextColor.GRAY)).maxLength(64).width(200).build()
                        )).build())
                .type(DialogType.multiAction(List.of(
                        ActionButton.create(mm.deserialize(unlinkBtnLabel), null, unlinkBtnWidth, DialogAction.customClick(LICENSE_UNLINK_KEY, null)),
                        ActionButton.create(mm.deserialize(licCancelLabel), null, licCancelWidth, DialogAction.customClick(LICENSE_CANCEL_KEY, null))
                )).build())
        );
    }

    private String cfg(String path, String def) {
        return plugin.getConfig().getString(path, def);
    }

    private void sendSyncMessage(CommandSender sender, String rawMiniMessage) {
        Runnable task = () -> sender.sendMessage(mm.deserialize(rawMiniMessage));
        if (sender instanceof Player player) {
            player.getScheduler().run(plugin, t -> task.run(), null);
        } else {
            Bukkit.getGlobalRegionScheduler().execute(plugin, task);
        }
    }

    @Override
    public boolean onCommand(@NotNull CommandSender sender, @NotNull Command command, @NotNull String label, @NotNull String[] args) {
        String cmdName = command.getName().toLowerCase();

        switch (cmdName) {
            case "changepassword" -> handleChangePassCommand(sender);
            case "forceunreg" -> handleForceUnreg(sender, args);
            case "forcechangepass" -> handleForceChangePass(sender, args);
            case "dauth" -> handleReload(sender, args);
        }
        return true;
    }

    private void handleChangePassCommand(CommandSender sender) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage(mm.deserialize(cfg("messages.only_players", "<red>Only players can use this command.")));
            return;
        }
        player.showDialog(cachedChangePassDialog);
    }

    @Override
    public void onPluginMessageReceived(@NotNull String channel, @NotNull Player player, byte @NotNull [] message) {
        if (!DialogAuth.LICENSE_CHANNEL.equals(channel)) return;

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(message))) {
            String action = in.readUTF();
            if (!"OPEN_DIALOG".equals(action)) return;

            plugin.getDb().getPlayerData(player.getName())
                    .whenComplete((data, ex) -> {
                        if (ex != null) {
                            sendSyncMessage(player, cfg("messages.database_error", "<red>Internal database error. Please try again later."));
                            return;
                        }
                        if (data == null) {
                            sendSyncMessage(player, cfg("messages.player_not_found", "<red>Player not found in the database."));
                            return;
                        }
                        Dialog dialog = data.isPremium() ? cachedLicenseUnlinkDialog : cachedLicenseLinkDialog;
                        player.getScheduler().run(plugin, t -> player.showDialog(dialog), null);
                    });
        } catch (IOException e) {
            plugin.getLogger().log(Level.WARNING, "Malformed license plugin message for " + player.getName(), e);
        }
    }

    @EventHandler
    public void onClick(PlayerCustomClickEvent event) {
        Key id = event.getIdentifier();
        if (!id.equals(CHANGE_PASS_KEY) && !id.equals(LICENSE_LINK_KEY)
                && !id.equals(LICENSE_UNLINK_KEY) && !id.equals(LICENSE_CANCEL_KEY)) {
            return;
        }

        if (!(event.getCommonConnection() instanceof PlayerGameConnection gameConn)) {
            return;
        }

        Player player = gameConn.getPlayer();
        player.closeDialog();

        if (id.equals(LICENSE_CANCEL_KEY)) {
            return;
        }

        DialogResponseView view = event.getDialogResponseView();
        if (view == null) {
            player.sendMessage(mm.deserialize(cfg("messages.missing_password", "<red>You didn't fill in all password fields.")));
            return;
        }

        if (id.equals(CHANGE_PASS_KEY)) {
            handleChangePassClick(player, view);
        } else {
            handleLicenseClick(player, view, id.equals(LICENSE_LINK_KEY));
        }
    }

    private void handleChangePassClick(Player player, DialogResponseView view) {
        String oldPass = view.getText("old_password");
        String newPass = view.getText("new_password");

        if (oldPass == null || oldPass.isEmpty() || newPass == null || newPass.isEmpty()) {
            player.sendMessage(mm.deserialize(cfg("messages.missing_password", "<red>You didn't fill in all password fields.")));
            return;
        }
        if (newPass.length() > 64 || newPass.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            player.sendMessage(mm.deserialize(cfg("messages.password_too_long", "<red>Password is too long! Maximum length is 72 bytes.")));
            return;
        }

        int minLength = plugin.getConfig().getInt("security.min_length", 6);
        if (newPass.length() < minLength) {
            String shortMsg = cfg("messages.password_too_short", "<red>Password is too short! Minimum length: <yellow>{min}</yellow> characters.")
                    .replace("{min}", String.valueOf(minLength));
            player.sendMessage(mm.deserialize(shortMsg));
            return;
        }

        int rounds = plugin.getConfig().getInt("security.bcrypt_rounds", 10);

        plugin.getDb().getPlayerData(player.getName())
                .thenComposeAsync(data -> {
                    if (data == null || data.passwordHash() == null || !BCrypt.checkpw(oldPass, data.passwordHash())) {
                        return CompletableFuture.completedFuture(false);
                    }
                    String newHash = BCrypt.hashpw(newPass, BCrypt.gensalt(rounds));
                    // invalidate IP session on password change
                    DatabaseManager.PlayerData updated = new DatabaseManager.PlayerData(
                            data.uuid(), data.username(), newHash, null, null, data.isPremium());
                    return plugin.getDb().savePlayer(updated).thenApply(v -> true);
                }, plugin.getAsyncExecutor())
                .whenComplete((changed, ex) -> {
                    if (ex != null) {
                        plugin.getLogger().log(Level.SEVERE, "Error changing password for " + player.getName(), ex);
                        sendSyncMessage(player, cfg("messages.database_error", "<red>Internal database error. Please try again later."));
                    } else if (Boolean.TRUE.equals(changed)) {
                        sendSyncMessage(player, cfg("messages.password_changed", "<green>Your password has been successfully updated!"));
                    } else {
                        sendSyncMessage(player, cfg("messages.wrong_password", "<red>Incorrect password!"));
                    }
                });
    }

    private void handleLicenseClick(Player player, DialogResponseView view, boolean linking) {
        String password = view.getText("password");
        if (password == null || password.isEmpty()) {
            player.sendMessage(mm.deserialize(cfg("messages.missing_password", "<red>You didn't fill in all password fields.")));
            return;
        }
        if (password.length() > 64 || password.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            player.sendMessage(mm.deserialize(cfg("messages.password_too_long", "<red>Password is too long! Maximum length is 72 bytes.")));
            return;
        }

        plugin.getDb().getPlayerData(player.getName())
                .thenComposeAsync(data -> {
                    if (data == null || data.passwordHash() == null || !BCrypt.checkpw(password, data.passwordHash())) {
                        return CompletableFuture.completedFuture(LicenseVerifyState.WRONG_PASSWORD);
                    }
                    if (!linking) {
                        DatabaseManager.PlayerData updated = new DatabaseManager.PlayerData(
                                data.uuid(), data.username(), data.passwordHash(), data.lastIp(), data.lastLogin(), false);
                        return plugin.getDb().savePlayer(updated).thenApply(v -> LicenseVerifyState.UNLINKED);
                    }
                    return CompletableFuture.completedFuture(LicenseVerifyState.PASSWORD_OK_FOR_LINK);
                }, plugin.getAsyncExecutor())
                .whenComplete((state, ex) -> {
                    if (ex != null) {
                        plugin.getLogger().log(Level.SEVERE, "Error verifying password for /license for " + player.getName(), ex);
                        sendSyncMessage(player, cfg("messages.database_error", "<red>Internal database error. Please try again later."));
                        return;
                    }
                    switch (state) {
                        case WRONG_PASSWORD -> sendSyncMessage(player, cfg("messages.wrong_password", "<red>Incorrect password!"));
                        case UNLINKED -> sendSyncMessage(player, cfg("messages.license_unlinked", "<green>License successfully unlinked! <yellow>Reconnect to log in with your password."));
                        case PASSWORD_OK_FOR_LINK -> player.getScheduler().run(plugin, t -> sendVerifyLinkToVelocity(player), null);
                    }
                });
    }

    private void sendVerifyLinkToVelocity(Player player) {
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream();
             DataOutputStream out = new DataOutputStream(baos)) {
            out.writeUTF("VERIFY_LINK");
            out.writeUTF(player.getName());
            player.sendPluginMessage(plugin, DialogAuth.LICENSE_CHANNEL, baos.toByteArray());
        } catch (IOException e) {
            plugin.getLogger().log(Level.SEVERE, "Failed to send VERIFY_LINK to Velocity for " + player.getName(), e);
        }
    }

    private enum LicenseVerifyState { WRONG_PASSWORD, UNLINKED, PASSWORD_OK_FOR_LINK }

    private void handleForceUnreg(CommandSender sender, String[] args) {
        if (!sender.hasPermission("dialogauth.admin")) {
            sender.sendMessage(mm.deserialize(cfg("messages.no_permission", "<red>You don't have permission to use this command.")));
            return;
        }
        if (args.length < 1) {
            sender.sendMessage(mm.deserialize(cfg("messages.forceunreg_usage", "<red>Usage: /forceunreg <player>")));
            return;
        }

        plugin.getDb().deletePlayer(args[0]).whenComplete((deleted, ex) -> {
            if (ex != null) {
                sendSyncMessage(sender, cfg("messages.database_error", "<red>Internal database error. Please try again later."));
            } else if (Boolean.TRUE.equals(deleted)) {
                sendSyncMessage(sender, cfg("messages.force_unregistered", "<green>Player <yellow>{player}</yellow>'s account has been successfully deleted.")
                        .replace("{player}", args[0]));
            } else {
                sendSyncMessage(sender, cfg("messages.player_not_found", "<red>Player not found in the database."));
            }
        });
    }

    private void handleForceChangePass(CommandSender sender, String[] args) {
        if (!sender.hasPermission("dialogauth.admin")) {
            sender.sendMessage(mm.deserialize(cfg("messages.no_permission", "<red>You don't have permission to use this command.")));
            return;
        }
        if (args.length < 2) {
            sender.sendMessage(mm.deserialize(cfg("messages.forcechangepass_usage", "<red>Usage: /forcechangepass <player> <new_password>")));
            return;
        }

        String newPass = args[1];
        if (newPass.length() > 64 || newPass.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            sender.sendMessage(mm.deserialize(cfg("messages.password_too_long", "<red>Password is too long! Maximum length is 72 bytes.")));
            return;
        }

        int rounds = plugin.getConfig().getInt("security.bcrypt_rounds", 10);

        plugin.getDb().getPlayerData(args[0])
                .thenComposeAsync(data -> {
                    if (data == null) {
                        return CompletableFuture.completedFuture(false);
                    }
                    String newHash = BCrypt.hashpw(newPass, BCrypt.gensalt(rounds));
                    // invalidate IP session on forced password change
                    DatabaseManager.PlayerData updated = new DatabaseManager.PlayerData(
                            data.uuid(), data.username(), newHash, null, null, data.isPremium());
                    return plugin.getDb().savePlayer(updated).thenApply(v -> true);
                }, plugin.getAsyncExecutor())
                .whenComplete((found, ex) -> {
                    if (ex != null) {
                        plugin.getLogger().log(Level.SEVERE, "Error during /forcechangepass for " + args[0], ex);
                        sendSyncMessage(sender, cfg("messages.database_error", "<red>Internal database error. Please try again later."));
                    } else if (Boolean.TRUE.equals(found)) {
                        sendSyncMessage(sender, cfg("messages.force_password_changed", "<green>Player <yellow>{player}</yellow>'s password has been forcefully changed.")
                                .replace("{player}", args[0]));
                    } else {
                        sendSyncMessage(sender, cfg("messages.player_not_found", "<red>Player not found in the database."));
                    }
                });
    }

    private void handleReload(CommandSender sender, String[] args) {
        if (!sender.hasPermission("dialogauth.admin")) {
            sender.sendMessage(mm.deserialize(cfg("messages.no_permission", "<red>You don't have permission to use this command.")));
            return;
        }
        if (args.length > 0 && args[0].equalsIgnoreCase("reload")) {
            plugin.reloadPlugin();
            sender.sendMessage(mm.deserialize(cfg("messages.config_reloaded", "<green>Plugin configuration reloaded successfully!")));
        } else {
            sender.sendMessage(mm.deserialize(cfg("messages.reload_usage", "<red>Usage: /dauth reload")));
        }
    }
}
