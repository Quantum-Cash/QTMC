//! The window. It only shows engine snapshots and collects input; no money logic lives here.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Button, CentralPanel, Color32, CornerRadius, Frame, Key, Layout, Margin, Panel,
    ProgressBar, RichText, ScrollArea, Sense, Stroke, TextEdit, Ui, Vec2,
};
use qtmc_node::node::{BlockView, NetworkMode};
use qtmc_node::wallet::WalletKeystore;
use zeroize::{Zeroize, Zeroizing};

use crate::engine::{Engine, Found, Options, Snapshot, Sync, TxDetails, WalletState};
use crate::format::{amount, group, parse_amount, short, time};
use crate::index::Payment;
use crate::payment::Plan;
use crate::pending::Pending;
use crate::settings::{parse_peer, Settings, DEFAULT_PEER};

const BG: Color32 = Color32::from_rgb(0x12, 0x0B, 0x24);
const SIDE: Color32 = Color32::from_rgb(0x1A, 0x12, 0x33);
const PANEL: Color32 = Color32::from_rgb(0x21, 0x17, 0x3F);
const LINE: Color32 = Color32::from_rgb(0x3D, 0x32, 0x69);
const INK: Color32 = Color32::from_rgb(0xF3, 0xF0, 0xFF);
const MUTE: Color32 = Color32::from_rgb(0xB4, 0xAA, 0xCF);
const VIOLET: Color32 = Color32::from_rgb(0x7C, 0x4D, 0xEE);
const CYAN: Color32 = Color32::from_rgb(0x22, 0xC3, 0xDF);
const PEACH: Color32 = Color32::from_rgb(0xFD, 0xBA, 0x74);
const OK: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
const BAD: Color32 = Color32::from_rgb(0xFF, 0x8A, 0x8A);

const MIN_PASSPHRASE: usize = 10;
const ROW: f32 = 46.0;
const FIELD: Margin = Margin::symmetric(10, 8);

pub struct Launch {
    pub data_dir: PathBuf,
    pub network: NetworkMode,
    /// Overrides the saved nodes for this run.
    pub peers: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Send,
    Receive,
    Activity,
    Search,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Payments,
    Mining,
}

enum Setup {
    Choose,
    Create,
    /// A new wallet exists; the user must deal with the backup before going on.
    Backup,
}

struct Wallet {
    file: PathBuf,
    keystore: Arc<WalletKeystore>,
}

enum SendStep {
    Form,
    Review { plan: Plan, new_address: bool },
    Sending,
    Done { to: String, amount: u64, ids: Vec<String> },
}

type Task<T> = Receiver<Result<T, String>>;

pub struct App {
    data_dir: PathBuf,
    settings: Settings,
    engine: Result<Arc<Engine>, String>,
    logo: egui::TextureHandle,
    test_network: bool,

    wallet: Option<Wallet>,
    setup: Setup,
    page: Page,
    message: Option<(String, bool, Instant)>,

    path_input: String,
    pass: Zeroizing<String>,
    pass_again: Zeroizing<String>,
    creating: Option<Task<(PathBuf, WalletKeystore)>>,
    backup_done: bool,
    backup_risk: bool,

    to: String,
    amount: String,
    send_error: Option<String>,
    step: SendStep,
    sending: Option<(Plan, Task<Vec<String>>)>,

    filter: Filter,
    query: String,
    found: Option<Result<Found, String>>,
    peers_input: String,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, launch: Launch) -> Self {
        style(&cc.egui_ctx);
        let mut settings = Settings::load(&launch.data_dir);
        let mut run = settings.clone();
        if !launch.peers.is_empty() {
            run.peers = launch.peers;
        }
        let ctx = cc.egui_ctx.clone();
        let options = Options {
            data_dir: launch.data_dir.clone(),
            network: launch.network,
            peers: run.peer_targets(),
        };
        let engine = Engine::start(options, move || ctx.request_repaint());

        let mut message = None;
        let mut wallet = None;
        if let Some(file) = settings.wallet_file.clone() {
            match WalletKeystore::load_from_file(&file) {
                Ok(ks) => wallet = Some(Wallet { file, keystore: Arc::new(ks) }),
                Err(e) => {
                    message = Some((format!("Cannot open {}: {e}", file.display()), false, Instant::now()));
                    settings.wallet_file = None;
                }
            }
        }
        if let (Ok(engine), Some(w)) = (&engine, &wallet) {
            engine.set_address(Some(w.keystore.address.clone()));
        }
        let logo = eframe::icon_data::from_png_bytes(include_bytes!("../assets/logo.png")).unwrap_or_default();
        let image = egui::ColorImage::from_rgba_unmultiplied(
            [logo.width as usize, logo.height as usize],
            &logo.rgba,
        );
        Self {
            data_dir: launch.data_dir,
            peers_input: settings.peers.join("\n"),
            settings,
            engine,
            logo: cc.egui_ctx.load_texture("logo", image, egui::TextureOptions::LINEAR),
            test_network: launch.network == NetworkMode::Devnet,
            wallet,
            setup: Setup::Choose,
            page: Page::Overview,
            message,
            path_input: String::new(),
            pass: Zeroizing::default(),
            pass_again: Zeroizing::default(),
            creating: None,
            backup_done: false,
            backup_risk: false,
            to: String::new(),
            amount: String::new(),
            send_error: None,
            step: SendStep::Form,
            sending: None,
            filter: Filter::All,
            query: String::new(),
            found: None,
        }
    }

    fn say(&mut self, text: impl Into<String>, good: bool) {
        self.message = Some((text.into(), good, Instant::now()));
    }

    fn forget_passphrases(&mut self, ctx: &egui::Context) {
        self.pass.zeroize();
        self.pass_again.zeroize();
        // The text fields keep their own undo history.
        for id in ["pass", "pass_again"] {
            egui::text_edit::TextEditState::default().store(ctx, egui::Id::new(id));
        }
    }

    fn open_wallet(&mut self, file: PathBuf, keystore: WalletKeystore) {
        if let Ok(engine) = &self.engine {
            engine.set_address(Some(keystore.address.clone()));
        }
        // A relative path would stop working when the app starts from another folder.
        let file = std::path::absolute(&file).unwrap_or(file);
        self.settings.wallet_file = Some(file.clone());
        if let Err(e) = self.settings.save(&self.data_dir) {
            self.say(format!("Cannot save the settings: {e}"), false);
        }
        self.wallet = Some(Wallet { file, keystore: Arc::new(keystore) });
        self.page = Page::Overview;
        self.step = SendStep::Form;
        self.setup = Setup::Choose;
        self.path_input.clear();
    }

    fn open_file(&mut self, file: PathBuf) {
        match WalletKeystore::load_from_file(&file) {
            Ok(ks) => self.open_wallet(file, ks),
            Err(e) => self.say(format!("This is not a QTMC wallet file: {e}"), false),
        }
    }

    fn close_wallet(&mut self) {
        if let Ok(engine) = &self.engine {
            engine.set_address(None);
        }
        self.wallet = None;
        self.step = SendStep::Form;
        self.setup = Setup::Choose;
    }

    fn save_backup(&mut self) -> bool {
        let Some(wallet) = &self.wallet else { return false };
        let name = format!("qtmc-wallet-backup-{}.json", &wallet.keystore.address[5..13]);
        let Some(target) = rfd::FileDialog::new()
            .set_title("Save a backup copy of the wallet file")
            .set_file_name(name)
            .add_filter("Wallet file", &["json"])
            .save_file()
        else {
            return false;
        };
        let same = std::path::absolute(&target).ok() == std::path::absolute(&wallet.file).ok();
        let result = if same {
            Err("Choose another folder or name: that is the wallet file itself.".to_string())
        } else {
            wallet
                .keystore
                .save_to_file(&target, true)
                .and_then(|()| WalletKeystore::load_from_file(&target))
                .map_err(|e| e.to_string())
                .and_then(|copy| if copy == *wallet.keystore { Ok(()) } else { Err("the copy differs".into()) })
        };
        match result {
            Ok(()) => {
                self.say(format!("Backup saved: {}", target.display()), true);
                true
            }
            Err(e) => {
                self.say(format!("The backup failed: {e}"), false);
                false
            }
        }
    }

    // ----- first start ------------------------------------------------------------------

    fn setup_page(&mut self, ui: &mut Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(40.0);
            ui.image((self.logo.id(), Vec2::splat(96.0)));
            ui.add_space(12.0);
            ui.label(RichText::new("QTMC Wallet").size(30.0).strong().color(INK));
            ui.add_space(24.0);
            ui.allocate_ui_with_layout(Vec2::new(520.0, 0.0), Layout::top_down(Align::Min), |ui| {
                card(ui, |ui| match self.setup {
                    Setup::Choose => self.choose(ui),
                    Setup::Create => self.create(ui),
                    Setup::Backup => self.backup(ui),
                });
                ui.add_space(12.0);
                note(ui, "Quantum Cash is experimental. Your key never leaves this computer, and nobody can restore a lost wallet file or passphrase.");
            });
        });
    }

    fn choose(&mut self, ui: &mut Ui) {
        title(ui, "Welcome");
        ui.label("A wallet file holds your key, protected by a passphrase.");
        ui.add_space(12.0);
        if primary(ui, "Create a new wallet", true) {
            self.setup = Setup::Create;
        }
        ui.add_space(18.0);
        ui.label(RichText::new("Already have a wallet file?").strong());
        ui.label(muted("Files made with the qtmc-wallet command work here too."));
        ui.add_space(6.0);
        if ui.button("Choose wallet file…").clicked() {
            if let Some(file) = rfd::FileDialog::new()
                .set_title("Open a QTMC wallet file")
                .add_filter("Wallet file", &["json"])
                .add_filter("All files", &["*"])
                .pick_file()
            {
                self.open_file(file);
            }
        }
        ui.add_space(6.0);
        let go = ui
            .horizontal(|ui| {
                let input = field(&mut self.path_input)
                    .hint_text("or type the path to the file")
                    .desired_width(380.0);
                let typed = ui.add(input);
                let enter = typed.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                let open = ui.add_enabled(!self.path_input.trim().is_empty(), Button::new("Open"));
                open.clicked() || enter
            })
            .inner;
        if go && !self.path_input.trim().is_empty() {
            self.open_file(PathBuf::from(self.path_input.trim().trim_matches('"')));
        }
    }

    fn create(&mut self, ui: &mut Ui) {
        if let Some(task) = &self.creating {
            match task.try_recv() {
                Ok(Ok((file, keystore))) => {
                    self.creating = None;
                    self.open_wallet(file, keystore);
                    self.setup = Setup::Backup;
                    self.backup_done = false;
                    self.backup_risk = false;
                    return;
                }
                Ok(Err(e)) => {
                    self.creating = None;
                    self.say(e, false);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Creating your key…");
                    });
                    return;
                }
                Err(_) => self.creating = None,
            }
        }
        title(ui, "Choose a passphrase");
        ui.label("You need it for every payment. Use several words that nobody can guess, and write them down.");
        ui.add_space(10.0);
        ui.label("Passphrase");
        password(ui, "pass", &mut self.pass);
        ui.add_space(6.0);
        ui.label("Passphrase again");
        password(ui, "pass_again", &mut self.pass_again);
        ui.add_space(6.0);
        let length = self.pass.chars().count();
        let problem = if length == 0 {
            None
        } else if length < MIN_PASSPHRASE {
            Some(format!("Use at least {MIN_PASSPHRASE} characters."))
        } else if !self.pass_again.is_empty() && *self.pass != *self.pass_again {
            Some("The two passphrases are different.".to_string())
        } else {
            None
        };
        ui.label(RichText::new(problem.as_deref().unwrap_or(" ")).color(PEACH));
        let ready = length >= MIN_PASSPHRASE && *self.pass == *self.pass_again;
        ui.horizontal(|ui| {
            if primary(ui, "Create wallet", ready) {
                let pass = std::mem::take(&mut self.pass);
                self.creating = Some(create_wallet(self.data_dir.clone(), pass, ui.ctx().clone()));
                self.forget_passphrases(ui.ctx());
            }
            if ui.button("Back").clicked() {
                self.forget_passphrases(ui.ctx());
                self.setup = Setup::Choose;
            }
        });
    }

    fn backup(&mut self, ui: &mut Ui) {
        title(ui, "Save a backup copy");
        ui.label("If this computer breaks, the backup and your passphrase are the only way to get your coins back. Keep the copy on a USB stick or another safe place.");
        ui.add_space(12.0);
        if primary(ui, "Save backup copy…", true) && self.save_backup() {
            self.backup_done = true;
        }
        if self.backup_done {
            ui.label(RichText::new("✔ Backup saved").color(OK));
        }
        ui.add_space(12.0);
        if !self.backup_done {
            ui.checkbox(&mut self.backup_risk, "I'll make the backup later. I know I can lose my coins without it.");
        }
        ui.add_space(6.0);
        if ui.add_enabled(self.backup_done || self.backup_risk, Button::new("Continue")).clicked() {
            self.setup = Setup::Choose;
        }
    }

    // ----- main window ------------------------------------------------------------------

    fn sidebar(&mut self, ui: &mut Ui, snap: &Snapshot) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.image((self.logo.id(), Vec2::splat(34.0)));
            ui.label(RichText::new("QTMC Wallet").size(18.0).strong().color(INK));
        });
        ui.add_space(18.0);
        for (page, name) in [
            (Page::Overview, "Overview"),
            (Page::Send, "Send"),
            (Page::Receive, "Receive"),
            (Page::Activity, "Activity"),
            (Page::Search, "Search"),
            (Page::Settings, "Settings"),
        ] {
            let on = self.page == page;
            let text = RichText::new(name).size(16.0).color(if on { INK } else { MUTE });
            let button = Button::new(text)
                .fill(if on { VIOLET.gamma_multiply(0.45) } else { Color32::TRANSPARENT })
                .stroke(Stroke::NONE)
                .min_size(Vec2::new(ui.available_width(), 38.0));
            if ui.add(button.right_text("")).clicked() {
                self.page = page;
            }
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.add_space(6.0);
            ui.label(muted(format!("Block {}", group(snap.height))));
            let (dot, text) = match snap.sync {
                Sync::Ready => (OK, "Up to date"),
                Sync::Connecting => (PEACH, "Connecting…"),
                Sync::Syncing { .. } => (PEACH, "Catching up…"),
            };
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                ui.painter().circle_filled(rect.center(), 4.5, dot);
                ui.label(RichText::new(text).color(INK));
            });
            if self.test_network {
                ui.label(RichText::new("TEST NETWORK").color(PEACH).strong());
            }
        });
    }

    fn banner(&mut self, ui: &mut Ui, snap: &Snapshot) {
        if let Some(problem) = &snap.problem {
            ui.label(RichText::new(problem).color(BAD));
        }
        match snap.sync {
            Sync::Ready => {}
            Sync::Connecting => {
                boxed(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Connecting to the QTMC network. You can send once connected.");
                    });
                });
                ui.add_space(12.0);
            }
            Sync::Syncing { have, goal } => {
                boxed(ui, |ui| {
                    ui.label(format!(
                        "Downloading the chain: block {} of about {}. Your balance is complete when this is done.",
                        group(have),
                        group(goal)
                    ));
                    ui.add_space(4.0);
                    ui.add(ProgressBar::new(have as f32 / goal.max(1) as f32).fill(VIOLET).desired_height(10.0));
                });
                ui.add_space(12.0);
            }
        }
    }

    fn overview(&mut self, ui: &mut Ui, snap: &Snapshot, w: &WalletState) {
        heading(ui, "Overview");
        card(ui, |ui| {
            ui.label(muted("Available to send"));
            ui.horizontal(|ui| {
                ui.label(RichText::new(amount(w.available)).size(38.0).strong().color(INK));
                ui.label(RichText::new("QTMC").size(18.0).color(MUTE));
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if w.returning > 0 {
                    ui.label(format!("{} QTMC of change is on its way back.", amount(w.returning)));
                }
                if w.locked > 0 {
                    ui.label(muted(format!("{} QTMC is still locked.", amount(w.locked)))).on_hover_text(
                        "Mining rewards can be spent after 100 blocks, about 50 minutes. Some coins are locked until a later block.",
                    );
                }
            });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if primary(ui, "Send", true) {
                    self.page = Page::Send;
                }
                if ui.button("Receive").clicked() {
                    self.page = Page::Receive;
                }
            });
        });
        ui.add_space(18.0);
        ui.label(RichText::new("Latest activity").size(18.0).strong().color(INK));
        ui.add_space(4.0);
        let mut open = None;
        for p in &w.pending {
            pending_row(ui, p, &mut open);
        }
        if w.payments.is_empty() && w.pending.is_empty() {
            ui.label(muted("Nothing yet. Payments show up here once they are in a block."));
        }
        let room = (ui.available_height() / (ROW + 6.0)).floor().max(3.0) as usize;
        for p in w.payments.iter().take(room.saturating_sub(w.pending.len()).max(3)) {
            payment_row(ui, p, snap.height, &mut open);
        }
        self.open_tx(open);
    }

    fn open_tx(&mut self, txid: Option<String>) {
        if let Some(txid) = txid {
            self.query = txid;
            self.page = Page::Search;
            self.run_search();
        }
    }

    fn send(&mut self, ui: &mut Ui, snap: &Snapshot, w: &WalletState) {
        heading(ui, "Send");
        if let Some((plan, task)) = &self.sending {
            match task.try_recv() {
                Ok(Ok(ids)) => {
                    self.step = SendStep::Done { to: plan.to.clone(), amount: plan.amount(), ids };
                    self.sending = None;
                    self.to.clear();
                    self.amount.clear();
                }
                Ok(Err(e)) => {
                    self.send_error = Some(e);
                    self.step = SendStep::Form;
                    self.sending = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(_) => {
                    self.send_error = Some("Sending stopped unexpectedly. Check Activity before you try again.".into());
                    self.step = SendStep::Form;
                    self.sending = None;
                }
            }
        }
        match &self.step {
            SendStep::Form => self.send_form(ui, snap, w),
            SendStep::Review { .. } => self.send_review(ui),
            SendStep::Sending => {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Signing and sending…");
                    });
                });
            }
            SendStep::Done { to, amount: sum, ids } => {
                let mut open = None;
                let mut again = false;
                card(ui, |ui| {
                    ui.label(RichText::new("✔ Payment sent").size(22.0).strong().color(OK));
                    ui.add_space(6.0);
                    ui.label(format!("{} QTMC to {to}", amount(*sum)));
                    ui.label(muted("It is usually in a block within a minute or two. Keep the app open until then if you can."));
                    ui.add_space(8.0);
                    for id in ids {
                        ui.horizontal(|ui| {
                            ui.label(muted("Transaction"));
                            ui.monospace(short(id));
                            copy_button(ui, "Copy ID", id);
                        });
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Show activity").clicked() {
                            open = Some(());
                        }
                        again = ui.button("Send another").clicked();
                    });
                });
                if open.is_some() {
                    self.page = Page::Activity;
                }
                if again || open.is_some() {
                    self.step = SendStep::Form;
                }
            }
        }
    }

    fn send_form(&mut self, ui: &mut Ui, snap: &Snapshot, w: &WalletState) {
        card(ui, |ui| {
            ui.label("To address");
            ui.add(field(&mut self.to).hint_text("qtmc1…").desired_width(f32::INFINITY));
            ui.add_space(10.0);
            ui.label("Amount");
            ui.horizontal(|ui| {
                ui.add(field(&mut self.amount).hint_text("0.00").desired_width(220.0));
                ui.label("QTMC");
                if ui.add_enabled(w.max_sendable > 0, Button::new("Use maximum")).clicked() {
                    self.amount = amount(w.max_sendable).replace(',', "");
                }
            });
            ui.label(muted(format!(
                "Available: {} QTMC. At most {} can go in one payment after the network fee.",
                amount(w.available),
                amount(w.max_sendable)
            )));
            ui.add_space(12.0);
            let filled = !self.to.trim().is_empty() && !self.amount.trim().is_empty();
            if primary(ui, "Review payment", filled && snap.sync == Sync::Ready) {
                self.send_error = None;
                match self.make_plan() {
                    Ok(step) => self.step = step,
                    Err(e) => self.send_error = Some(e),
                }
            }
            if snap.sync != Sync::Ready {
                ui.label(muted("You can send when the wallet is up to date."));
            }
            if let Some(e) = &self.send_error {
                ui.label(RichText::new(e).color(BAD));
            }
        });
    }

    fn make_plan(&self) -> Result<SendStep, String> {
        let engine = self.engine.as_ref().map_err(Clone::clone)?;
        let units = parse_amount(&self.amount)?;
        let plan = engine.plan(&self.to, units)?;
        // Addresses have no checksum, so a typing mistake can look like a valid address.
        let new_address =
            matches!(engine.search(&plan.to)?, Found::Address { payments, .. } if payments.is_empty());
        Ok(SendStep::Review { plan, new_address })
    }

    fn send_review(&mut self, ui: &mut Ui) {
        let SendStep::Review { plan, new_address } = &self.step else { return };
        let (plan, new_address) = (plan.clone(), *new_address);
        let own = self.wallet.as_ref().is_some_and(|w| w.keystore.address == plan.to);
        let mut go = false;
        let mut back = false;
        card(ui, |ui| {
            title(ui, "Check before you send");
            ui.label(muted("To"));
            ui.label(RichText::new(&plan.to).monospace().color(INK));
            ui.add_space(8.0);
            egui::Grid::new("review").num_columns(2).spacing([24.0, 6.0]).show(ui, |ui| {
                for (name, units) in [
                    ("Amount", plan.amount()),
                    ("Network fee", plan.fee()),
                    ("Total", plan.amount() + plan.fee()),
                ] {
                    ui.label(muted(name));
                    ui.label(RichText::new(format!("{} QTMC", amount(units))).strong().color(INK));
                    ui.end_row();
                }
            });
            ui.add_space(8.0);
            if plan.parts.len() > 1 {
                ui.label(format!(
                    "Your balance is made of many small coins, so this goes out as {} transactions to the same address.",
                    plan.parts.len()
                ));
            }
            if own {
                ui.label(RichText::new("This is your own address.").color(PEACH));
            } else if new_address {
                ui.label(RichText::new("This address has never received a payment. Compare every character: coins sent to a wrong address are lost.").color(PEACH));
            }
            ui.label("A payment cannot be undone.");
            ui.add_space(10.0);
            ui.label("Passphrase");
            let enter = password(ui, "pass", &mut self.pass);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let ready = !self.pass.is_empty();
                go = primary(ui, "Send now", ready) || (enter && ready);
                back = ui.button("Back").clicked();
            });
        });
        if go {
            if let (Ok(engine), Some(wallet)) = (&self.engine, &self.wallet) {
                let (tx, rx) = channel();
                let (engine, keystore) = (Arc::clone(engine), Arc::clone(&wallet.keystore));
                let pass = std::mem::take(&mut self.pass);
                let (job, ctx) = (plan.clone(), ui.ctx().clone());
                std::thread::spawn(move || {
                    let _ = tx.send(engine.send(&keystore, &pass, &job));
                    ctx.request_repaint();
                });
                self.sending = Some((plan, rx));
                self.step = SendStep::Sending;
            }
            self.forget_passphrases(ui.ctx());
        } else if back {
            self.forget_passphrases(ui.ctx());
            self.step = SendStep::Form;
        }
    }

    fn receive(&mut self, ui: &mut Ui, w: &WalletState) {
        heading(ui, "Receive");
        card(ui, |ui| {
            ui.label("Give this address to the sender. You can use it as often as you like.");
            ui.add_space(12.0);
            boxed(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(&w.address).monospace().size(17.0).color(CYAN)).selectable(true));
            });
            ui.add_space(12.0);
            if primary(ui, "Copy address", true) {
                ui.ctx().copy_text(w.address.clone());
                self.say("Address copied", true);
            }
            ui.add_space(8.0);
            ui.label(muted("The chain is public: anyone who knows this address can see its balance and payments."));
        });
    }

    fn activity(&mut self, ui: &mut Ui, snap: &Snapshot, w: &WalletState) {
        heading(ui, "Activity");
        ui.horizontal(|ui| {
            for (filter, name) in [(Filter::All, "All"), (Filter::Payments, "Payments"), (Filter::Mining, "Mining rewards")] {
                ui.selectable_value(&mut self.filter, filter, name);
            }
        });
        ui.add_space(8.0);
        let mut open = None;
        let mut forget = None;
        if self.filter != Filter::Mining {
            for p in &w.pending {
                pending_row(ui, p, &mut open);
                if let Some(reason) = &p.failed {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(reason).color(BAD));
                        if ui.button("Remove from list").clicked() {
                            forget = Some(p.txid());
                        }
                    });
                }
            }
        }
        let rows: Vec<&Payment> = w
            .payments
            .iter()
            .filter(|p| match self.filter {
                Filter::All => true,
                Filter::Payments => !p.is_new_coins(),
                Filter::Mining => p.is_new_coins(),
            })
            .collect();
        payment_list(ui, &rows, snap.height, &mut open);
        if let (Some(id), Ok(engine)) = (forget, &self.engine) {
            if let Err(e) = engine.forget_failed(&id) {
                self.say(e, false);
            }
        }
        self.open_tx(open);
    }

    fn run_search(&mut self) {
        if let Ok(engine) = &self.engine {
            self.found = Some(engine.search(&self.query));
        }
    }

    fn search(&mut self, ui: &mut Ui, snap: &Snapshot) {
        heading(ui, "Search");
        ui.horizontal(|ui| {
            let width = ui.available_width() - 90.0;
            let input = field(&mut self.query)
                .hint_text("Transaction ID, address, block number or block hash")
                .desired_width(width);
            let typed = ui.add(input);
            let enter = typed.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            if primary(ui, "Search", true) || enter {
                self.run_search();
            }
        });
        if snap.sync != Sync::Ready {
            ui.label(muted("The newest payments can be missing until the wallet is up to date."));
        }
        ui.add_space(12.0);
        let mut open = None;
        match &self.found {
            None => {
                ui.label(muted("Search runs on this computer. Nobody sees what you look for."));
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(PEACH));
            }
            Some(Ok(Found::Nothing)) => {
                ui.label("Nothing found. A payment can only be found once it is in a block.");
            }
            Some(Ok(Found::Tx(tx))) => {
                ScrollArea::vertical().auto_shrink(false).show(ui, |ui| tx_card(ui, tx, snap.height, &mut open));
            }
            Some(Ok(Found::Block(block))) => block_card(ui, block, &mut open),
            Some(Ok(Found::Address { address, spendable, locked, payments })) => {
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.monospace(address);
                        copy_button(ui, "Copy", address);
                    });
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{} QTMC", amount(spendable + locked))).size(22.0).strong().color(INK));
                        if *locked > 0 {
                            ui.label(muted(format!("of which {} locked", amount(*locked))));
                        }
                    });
                    ui.label(muted(format!("{} transactions", group(payments.len() as u64))));
                });
                ui.add_space(8.0);
                let rows: Vec<&Payment> = payments.iter().collect();
                payment_list(ui, &rows, snap.height, &mut open);
            }
        }
        if let Some(query) = open {
            self.query = query;
            self.run_search();
        }
    }

    fn settings_page(&mut self, ui: &mut Ui, snap: &Snapshot) {
        heading(ui, "Settings");
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            card(ui, |ui| {
                title(ui, "Wallet file");
                if let Some(w) = &self.wallet {
                    ui.label(muted(w.file.display().to_string()));
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Save backup copy…").clicked() {
                        self.save_backup();
                    }
                    let busy = self.sending.is_some();
                    if ui.add_enabled(!busy, Button::new("Open or create another wallet")).clicked() {
                        self.close_wallet();
                    }
                });
                ui.label(muted("Opening another wallet does not delete this file."));
            });
            ui.add_space(12.0);
            card(ui, |ui| {
                title(ui, "Network");
                ui.label(format!("Connected nodes: {}", snap.peers));
                ui.label(muted("The app connects only to these nodes, one per line. It accepts no connections from others."));
                ui.add_space(4.0);
                ui.add(TextEdit::multiline(&mut self.peers_input).margin(FIELD).desired_rows(2).desired_width(360.0));
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        self.save_peers();
                    }
                    if ui.button("Use the default").clicked() {
                        self.peers_input = DEFAULT_PEER.to_string();
                        self.save_peers();
                    }
                });
            });
            ui.add_space(12.0);
            card(ui, |ui| {
                title(ui, "About");
                ui.label(format!("QTMC Wallet {} for Quantum Cash, www.qtmc.fyi", env!("CARGO_PKG_VERSION")));
                ui.label(muted(format!("Chain data: {}", self.data_dir.display())));
                ui.label(muted("Experimental software under the Apache 2.0 licence, without any warranty."));
            });
        });
    }

    fn save_peers(&mut self) {
        let peers: Vec<String> =
            self.peers_input.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        let problem = if peers.is_empty() {
            Some("Enter at least one node.")
        } else {
            peers.iter().find_map(|p| parse_peer(p).err())
        };
        if let Some(e) = problem {
            return self.say(e, false);
        }
        self.settings.peers = peers;
        match self.settings.save(&self.data_dir) {
            Ok(()) => self.say("Saved. Restart the app to connect to these nodes.", true),
            Err(e) => self.say(format!("Cannot save the settings: {e}"), false),
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let snap = match &self.engine {
            Ok(engine) => engine.snapshot(),
            Err(e) => {
                let e = e.clone();
                CentralPanel::default().frame(Frame::new().fill(BG).inner_margin(40.0)).show(ui, |ui| {
                    heading(ui, "The wallet could not start");
                    ui.label(e);
                });
                return;
            }
        };
        if let Some((text, good, since)) = &self.message {
            let age = since.elapsed();
            if age > Duration::from_secs(if *good { 5 } else { 12 }) {
                self.message = None;
            } else {
                let color = if *good { OK } else { BAD };
                Panel::bottom("message")
                    .frame(Frame::new().fill(PANEL).inner_margin(Margin::symmetric(18, 10)))
                    .show(ui, |ui| ui.label(RichText::new(text).color(color)));
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
        }
        if self.wallet.is_none() || matches!(self.setup, Setup::Backup) {
            CentralPanel::default().frame(Frame::new().fill(BG)).show(ui, |ui| {
                ScrollArea::vertical().auto_shrink(false).show(ui, |ui| self.setup_page(ui));
            });
            return;
        }
        Panel::left("menu")
            .resizable(false)
            .exact_size(200.0)
            .show_separator_line(false)
            .frame(Frame::new().fill(SIDE).inner_margin(14.0))
            .show(ui, |ui| self.sidebar(ui, &snap));
        CentralPanel::default().frame(Frame::new().fill(BG).inner_margin(24.0)).show(ui, |ui| {
            self.banner(ui, &snap);
            let empty = WalletState::default();
            let wallet = snap.wallet.as_ref();
            if wallet.is_none() && !matches!(self.page, Page::Search | Page::Settings) {
                ui.spinner();
                return;
            }
            let wallet = wallet.unwrap_or(&empty);
            match self.page {
                Page::Overview => self.overview(ui, &snap, wallet),
                Page::Send => self.send(ui, &snap, wallet),
                Page::Receive => self.receive(ui, wallet),
                Page::Activity => self.activity(ui, &snap, wallet),
                Page::Search => self.search(ui, &snap),
                Page::Settings => self.settings_page(ui, &snap),
            }
        });
        if self.page != Page::Send && !self.pass.is_empty() {
            self.forget_passphrases(ui.ctx());
            self.step = SendStep::Form;
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.pass.zeroize();
        self.pass_again.zeroize();
        if let Ok(engine) = &self.engine {
            engine.stop();
        }
    }
}

/// Generate a key, save it, and prove that the saved file opens with the passphrase.
fn create_wallet(
    data_dir: PathBuf,
    pass: Zeroizing<String>,
    ctx: egui::Context,
) -> Task<(PathBuf, WalletKeystore)> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(new_wallet_file(&data_dir, &pass));
        ctx.request_repaint();
    });
    rx
}

fn new_wallet_file(data_dir: &Path, pass: &str) -> Result<(PathBuf, WalletKeystore), String> {
    let keystore = WalletKeystore::generate(pass).map_err(|e| format!("Cannot create the wallet: {e}"))?;
    let file = data_dir.join("wallets").join(format!("qtmc-wallet-{}.json", &keystore.address[5..13]));
    keystore.save_to_file(&file, false).map_err(|e| format!("Cannot save the wallet file: {e}"))?;
    WalletKeystore::load_from_file(&file)
        .and_then(|saved| saved.decrypt(pass))
        .map_err(|e| format!("The new wallet file could not be read back: {e}"))?;
    Ok((file, keystore))
}

// ----- building blocks ----------------------------------------------------------------------

fn style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.all_styles_mut(|s| {
        use egui::{FontFamily, FontId, TextStyle};
        s.text_styles = [
            (TextStyle::Heading, FontId::new(26.0, FontFamily::Proportional)),
            (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(15.0, FontFamily::Proportional)),
            (TextStyle::Small, FontId::new(13.0, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(14.0, FontFamily::Monospace)),
        ]
        .into();
        s.spacing.button_padding = Vec2::new(14.0, 8.0);
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.interact_size.y = 34.0;
        let v = &mut s.visuals;
        v.panel_fill = BG;
        v.window_fill = PANEL;
        v.extreme_bg_color = Color32::from_rgb(0x0B, 0x06, 0x18);
        v.faint_bg_color = SIDE;
        v.weak_text_color = Some(MUTE);
        v.selection.bg_fill = VIOLET.gamma_multiply(0.6);
        v.selection.stroke = Stroke::new(1.0, INK);
        let radius = CornerRadius::same(8);
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = radius;
            w.fg_stroke = Stroke::new(1.0, INK);
            w.bg_stroke = Stroke::new(1.0, LINE);
            w.weak_bg_fill = Color32::from_rgb(0x2D, 0x22, 0x55);
            w.bg_fill = Color32::from_rgb(0x2D, 0x22, 0x55);
        }
        // Checkboxes: dark box with a clearly visible edge.
        v.widgets.inactive.bg_fill = v.extreme_bg_color;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(0x6F, 0x5F, 0xA8));
        v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x3A, 0x2D, 0x6B);
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, VIOLET);
        v.widgets.active.weak_bg_fill = VIOLET;
    });
}

fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text).color(MUTE)
}

fn note(ui: &mut Ui, text: &str) {
    ui.label(muted(text).size(13.0));
}

fn heading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(26.0).strong().color(INK));
    ui.add_space(12.0);
}

fn title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(20.0).strong().color(INK));
    ui.add_space(6.0);
}

fn card<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(PANEL)
        .corner_radius(12)
        .inner_margin(20.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
}

fn boxed<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(SIDE)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(10)
        .inner_margin(14.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
}

fn primary(ui: &mut Ui, text: &str, enabled: bool) -> bool {
    let button = Button::new(RichText::new(text).strong().color(Color32::WHITE)).fill(VIOLET).stroke(Stroke::NONE);
    ui.add_enabled(enabled, button).clicked()
}

fn field(text: &mut String) -> TextEdit<'_> {
    TextEdit::singleline(text).margin(FIELD)
}

fn copy_button(ui: &mut Ui, label: &str, text: &str) {
    if ui.button(label).clicked() {
        ui.ctx().copy_text(text.to_string());
    }
}

/// Returns `true` when Enter was pressed in the field.
fn password(ui: &mut Ui, id: &str, text: &mut Zeroizing<String>) -> bool {
    // Reserve room once, so typing does not leave shorter copies behind in freed memory.
    if text.capacity() < 512 {
        let mut roomy = Zeroizing::new(String::with_capacity(512));
        roomy.push_str(text);
        *text = roomy;
    }
    let input = field(text)
        .id(egui::Id::new(id))
        .password(true)
        .char_limit(256)
        .desired_width(340.0);
    let r = ui.add(input);
    r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
}

fn payment_list(ui: &mut Ui, rows: &[&Payment], tip: u64, open: &mut Option<String>) {
    if rows.is_empty() {
        ui.label(muted("Nothing here yet."));
        return;
    }
    ScrollArea::vertical().auto_shrink(false).show_rows(ui, ROW, rows.len(), |ui, range| {
        for p in &rows[range] {
            payment_row(ui, p, tip, open);
        }
    });
}

fn payment_row(ui: &mut Ui, p: &Payment, tip: u64, open: &mut Option<String>) {
    let (name, color, sum) = if p.is_new_coins() {
        (if p.height == 0 { "Genesis allocation" } else { "Mining reward" }, PEACH, format!("+{}", amount(p.received)))
    } else if p.received >= p.sent {
        ("Received", OK, format!("+{}", amount(p.received - p.sent)))
    } else {
        ("Sent", CYAN, format!("−{}", amount(p.sent - p.received)))
    };
    let confirmations = tip.saturating_sub(p.height) + 1;
    let state = match confirmations {
        1 => "1 confirmation".to_string(),
        n if n < 100 => format!("{n} confirmations"),
        _ => format!("Block {}", group(p.height)),
    };
    if row(ui, name, color, &time(p.timestamp), &sum, &state) {
        *open = Some(hex::encode(p.txid));
    }
}

fn pending_row(ui: &mut Ui, p: &Pending, open: &mut Option<String>) {
    let (color, state) = if p.failed.is_some() { (BAD, "Refused") } else { (PEACH, "Waiting for a block") };
    let detail = format!("{} to {}", time(p.created), short(&p.to));
    if row(ui, "Sending", color, &detail, &format!("−{}", amount(p.amount + p.fee)), state) {
        *open = Some(hex::encode(p.txid()));
    }
}

/// One clickable line. Returns `true` when clicked.
fn row(ui: &mut Ui, name: &str, color: Color32, detail: &str, sum: &str, state: &str) -> bool {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW), Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, format!("{name}, {sum} QTMC, {detail}, {state}"))
    });
    if ui.is_rect_visible(rect) {
        let fill = if response.hovered() || response.has_focus() { Color32::from_rgb(0x2D, 0x22, 0x55) } else { SIDE };
        let paint = ui.painter();
        paint.rect_filled(rect, 8.0, fill);
        let body = egui::FontId::proportional(15.0);
        let small = egui::FontId::proportional(13.0);
        let (left, right) = (rect.left() + 14.0, rect.right() - 14.0);
        let (upper, lower) = (rect.top() + 14.0, rect.bottom() - 13.0);
        paint.text([left, upper].into(), egui::Align2::LEFT_CENTER, name, body.clone(), color);
        paint.text([left, lower].into(), egui::Align2::LEFT_CENTER, detail, small.clone(), MUTE);
        paint.text([right, upper].into(), egui::Align2::RIGHT_CENTER, sum, body, INK);
        paint.text([right, lower].into(), egui::Align2::RIGHT_CENTER, state, small, MUTE);
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

fn link(ui: &mut Ui, text: &str, target: &str, open: &mut Option<String>) {
    let label = RichText::new(text).monospace().color(CYAN);
    if ui.add(egui::Label::new(label).sense(Sense::click())).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
        *open = Some(target.to_string());
    }
}

fn tx_card(ui: &mut Ui, tx: &TxDetails, tip: u64, open: &mut Option<String>) {
    card(ui, |ui| {
        title(ui, if tx.new_coins { "New coins" } else { "Payment" });
        ui.horizontal(|ui| {
            ui.monospace(&tx.txid);
            copy_button(ui, "Copy ID", &tx.txid);
        });
        egui::Grid::new("tx").num_columns(2).spacing([24.0, 6.0]).show(ui, |ui| {
            ui.label(muted("Time"));
            ui.label(time(tx.timestamp));
            ui.end_row();
            ui.label(muted("Block"));
            link(ui, &group(tx.height), &tx.height.to_string(), open);
            ui.end_row();
            ui.label(muted("Confirmations"));
            ui.label(group(tip.saturating_sub(tx.height) + 1));
            ui.end_row();
            if !tx.new_coins {
                ui.label(muted("Network fee"));
                ui.label(format!("{} QTMC", amount(tx.fee())));
                ui.end_row();
            }
        });
        if !tx.new_coins {
            ui.add_space(10.0);
            ui.label(RichText::new("From").strong());
            // All coins of one address are shown as one line.
            let mut from: Vec<(&str, u64)> = Vec::new();
            for (address, value) in &tx.inputs {
                match from.iter_mut().find(|f| f.0 == address) {
                    Some(f) => f.1 += value,
                    None => from.push((address, *value)),
                }
            }
            for (address, value) in from {
                party(ui, address, value, "", open);
            }
        }
        ui.add_space(10.0);
        ui.label(RichText::new("To").strong());
        for (address, value, unlock) in &tx.outputs {
            let mut extra = String::new();
            if tx.inputs.iter().any(|i| i.0 == *address) {
                extra = "change".into();
            } else if *unlock > tip {
                extra = format!("locked until block {}", group(*unlock));
            }
            party(ui, address, *value, &extra, open);
        }
    });
}

fn party(ui: &mut Ui, address: &str, value: u64, extra: &str, open: &mut Option<String>) {
    ui.horizontal(|ui| {
        link(ui, address, address, open);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(format!("{} QTMC", amount(value)));
            ui.label(muted(extra));
        });
    });
}

fn block_card(ui: &mut Ui, block: &BlockView, open: &mut Option<String>) {
    card(ui, |ui| {
        title(ui, &format!("Block {}", group(block.header.height)));
        ui.horizontal(|ui| {
            ui.monospace(&block.hash);
            copy_button(ui, "Copy hash", &block.hash);
        });
        ui.label(muted(time(block.header.timestamp)));
        ui.horizontal(|ui| {
            if block.header.height > 0 {
                let previous = (block.header.height - 1).to_string();
                link(ui, "◀ previous", &previous, open);
            }
            link(ui, "next ▶", &(block.header.height + 1).to_string(), open);
        });
    });
    ui.add_space(8.0);
    ScrollArea::vertical().auto_shrink(false).show_rows(ui, ROW, block.transactions.len(), |ui, range| {
        for i in range {
            let tx = &block.transactions[i];
            let sum: u64 = tx.outputs.iter().map(|o| o.value).sum();
            let (name, color) = if i == 0 { ("New coins", PEACH) } else { ("Payment", CYAN) };
            let to = tx.outputs.first().map(|o| format!("to {}", short(&o.address))).unwrap_or_default();
            if row(ui, name, color, &to, &amount(sum), &short(&tx.txid)) {
                *open = Some(tx.txid.clone());
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_wallet_file_is_saved_and_opens() {
        let dir = std::env::temp_dir().join(format!("qtmc-ui-test-{}", std::process::id()));
        let (file, keystore) = new_wallet_file(&dir, "a long passphrase").unwrap();
        let saved = WalletKeystore::load_from_file(&file).unwrap();
        assert_eq!(saved, keystore);
        assert!(saved.decrypt("a long passphrase").is_ok());
        assert!(saved.decrypt("another passphrase").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
