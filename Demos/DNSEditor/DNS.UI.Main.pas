unit DNS.UI.Main;

interface

uses
  System.SysUtils,
  System.Types,
  System.UITypes,
  System.Classes,
  System.Variants,
  System.Generics.Collections,
  System.Threading,
  System.StrUtils,
  System.Math,
  FMX.Types,
  FMX.Controls,
  FMX.Forms,
  FMX.Graphics,
  FMX.Dialogs,
  FMX.StdCtrls,
  FMX.Controls.Presentation,
  FMX.Layouts,
  FMX.ListBox,
  FMX.Edit,
  FMX.Objects,
  FMX.TabControl,
  FMX.ListView.Types,
  FMX.ListView.Appearances,
  FMX.ListView.Adapters.Base,
  FMX.ListView,
  FMX.DialogService,
  FMX.Memo,
  FMX.ScrollBox,
  FMX.Ani,
  FMX.Effects,
  DNS.Base,
  DNS.Azure,
  DNS.Bunny,
  DNS.Cloudflare,
  DNS.DigitalOcean,
  DNS.Google,
  DNS.Route53,
  DNS.Vultr,
  DNS.Ubiquiti,
  DNS.Helpers;

type
  TDNSProviderType = (dpAzure, dpBunny, dpCloudflare, dpDigitalOcean, dpGoogle, dpRoute53, dpUbiquiti, dpVultr);

  TDNSProvierTypeHelper = record helper for TDNSProviderType
    function ToServiceName: string;
  end;

  // The provider, kept by every task that uses it: choosing another one or closing the form
  // does not take it away from a task that runs. One task uses it at a time.
  IProviderLink = interface
    procedure Use(const AWork: TProc<TBaseDNSProvider>);
    procedure Close;
    function IsClosed: Boolean;
  end;

  TMainForm = class(TForm)
    MainLayout: TLayout;
    HeaderLayout: TLayout;
    ContentLayout: TLayout;

    HeaderRect: TRectangle;
    AppTitle: TLabel;

    TabControl: TTabControl;
    TabZones: TTabItem;
    TabRecords: TTabItem;

    // Zones Tab
    ZonesLayout: TLayout;
    ZonesToolbar: TLayout;
    btnRefreshZones: TButton;
    btnAddZone: TButton;
    btnDeleteZone: TButton;
    ZonesList: TListView;

    // Records Tab
    RecordsLayout: TLayout;
    RecordsToolbar: TLayout;
    CurrentZoneLabel: TLabel;
    btnBackToZones: TButton;
    btnRefreshRecords: TButton;
    btnAddRecord: TButton;
    btnEditRecord: TButton;
    btnDeleteRecord: TButton;
    RecordsList: TListView;
    RecordTypeFilter: TComboBox;
    SearchEdit: TEdit;
    SearchButton: TSpeedButton;

    // Status Bar
    StatusBar: TLayout;
    StatusRect: TRectangle;
    StatusLabel: TLabel;
    ActivityIndicator: TAniIndicator;

    // API Setup Panel
    SetupPanel: TRectangle;
    SetupLayout: TLayout;
    SetupScrollBox: TVertScrollBox;
    SetupTitle: TLabel;
    ProviderLabel: TLabel;
    ProviderComboBox: TComboBox;
    ApiKeyEdit: TEdit;
    AzureLayout: TLayout;
    AzureTenantIdLabel: TLabel;
    AzureTenantIdEdit: TEdit;
    AzureClientIdLabel: TLabel;
    AzureClientIdEdit: TEdit;
    AzureClientSecretLabel: TLabel;
    AzureClientSecretEdit: TEdit;
    AzureSubscriptionLabel: TLabel;
    AzureSubscriptionIdEdit: TEdit;
    AzureResourceGroupLabel: TLabel;
    AzureResourceGroupEdit: TEdit;
    btnSaveApiKey: TButton;
    btnCancelSetup: TButton;

    // Record Edit Panel
    RecordEditPanel: TRectangle;
    RecordEditLayout: TLayout;
    RecordEditScrollBox: TVertScrollBox;
    RecordEditTitle: TLabel;
    edtRecordName: TEdit;
    cmbRecordType: TComboBox;
    edtRecordValue: TEdit;
    edtRecordTTL: TEdit;
    edtRecordPriority: TEdit;
    edtRecordWeight: TEdit;
    edtRecordPort: TEdit;
    edtRecordFlags: TEdit;
    edtRecordTag: TEdit;
    lblRecordName: TLabel;
    lblRecordType: TLabel;
    lblRecordValue: TLabel;
    lblRecordTTL: TLabel;
    lblRecordPriority: TLabel;
    lblRecordWeight: TLabel;
    lblRecordPort: TLabel;
    lblRecordFlags: TLabel;
    lblRecordTag: TLabel;
    btnSaveRecord: TButton;
    btnCancelRecord: TButton;
    RecordEditShadow: TShadowEffect;

    // Add Zone
    ZoneAddPanel: TRectangle;
    ZoneAddLayout: TLayout;
    ZoneAddScrollBox: TVertScrollBox;
    ZoneAddTitle: TLabel;
    edtZoneDomain: TEdit;
    lblZoneDomain: TLabel;
    btnSaveZone: TButton;
    btnCancelZone: TButton;
    ZoneAddShadow: TShadowEffect;

    // Animations
    SlideIn: TFloatAnimation;
    SlideOut: TFloatAnimation;
    FadeIn: TFloatAnimation;
    FadeOut: TFloatAnimation;

    procedure FormCreate(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
    procedure btnSaveApiKeyClick(Sender: TObject);
    procedure btnCancelSetupClick(Sender: TObject);
    procedure btnRefreshZonesClick(Sender: TObject);
    procedure btnAddZoneClick(Sender: TObject);
    procedure btnDeleteZoneClick(Sender: TObject);
    procedure btnSaveZoneClick(Sender: TObject);
    procedure btnCancelZoneClick(Sender: TObject);
    procedure ZonesListItemClick(const Sender: TObject; const AItem: TListViewItem);
    procedure btnBackToZonesClick(Sender: TObject);
    procedure btnRefreshRecordsClick(Sender: TObject);
    procedure btnAddRecordClick(Sender: TObject);
    procedure btnEditRecordClick(Sender: TObject);
    procedure btnDeleteRecordClick(Sender: TObject);
    procedure btnSaveRecordClick(Sender: TObject);
    procedure btnCancelRecordClick(Sender: TObject);
    procedure cmbRecordTypeChange(Sender: TObject);
    procedure RecordTypeFilterChange(Sender: TObject);
    procedure SearchButtonClick(Sender: TObject);
    procedure ProviderComboBoxChange(Sender: TObject);
  private
    FProvider: IProviderLink;
    FCurrentProviderType: TDNSProviderType;
    FCurrentZone: string;
    FZones: TObjectList<TDNSZone>;
    FRecords: TObjectList<TDNSRecord>;
    FEditingRecord: TDNSRecord;      // a copy, or nil for a new record
    FStatusCount: Integer;

    procedure SetProvider(AProvider: TBaseDNSProvider);
    procedure RunTask(const AFailed: string; const AWork: TProc<TBaseDNSProvider>; const ADone: TProc);
    procedure ShowRecordItem(ARecord: TDNSRecord);
    function SelectedRecord: TDNSRecord;
    procedure MigrateStoredCredentials;
    procedure DoHideSetupPanel(Sender: TObject);
    procedure DoHideZoneAddPanel(Sender: TObject);
    procedure DoHideRecordEditPanel(Sender: TObject);

    procedure InitializeProviders;
    procedure UpdateAuthFieldVisibility;
    function ProviderNameToType(const AName: string): TDNSProviderType;
    function CreateProviderFromCurrentSettings: Boolean;

    procedure LoadApiKey;
    procedure SaveApiKey;
    procedure ShowSetupPanel;
    procedure HideSetupPanel;
    procedure ShowRecordEditPanel(ARecord: TDNSRecord = nil);
    procedure HideRecordEditPanel;
    procedure ShowZoneAddPanel;
    procedure HideZoneAddPanel;
    procedure LoadZones;
    procedure LoadRecords(const AZone: string);
    procedure UpdateRecordFieldsVisibility;
    procedure SetStatus(const AMessage: string; AShowActivity: Boolean = False);
    procedure ClearStatus;
    procedure ShowError(const AMessage: string);
    procedure InitializeRecordTypes;
    procedure FilterRecords;
    function GetApiKeyPath: string;
    procedure LoadStoredCredentialsForCurrentProvider;

  public
  end;

var
  MainForm: TMainForm;

implementation

uses
  System.IOUtils, System.IniFiles, System.SyncObjs, ApiKeyStore;

{$R *.fmx}

type
  TProviderLink = class(TInterfacedObject, IProviderLink)
  strict private
    FProvider: TBaseDNSProvider;
    FLock: TCriticalSection;
    FClosed: Boolean;
  public
    constructor Create(AProvider: TBaseDNSProvider);
    destructor Destroy; override;
    procedure Use(const AWork: TProc<TBaseDNSProvider>);
    procedure Close;
    function IsClosed: Boolean;
  end;

constructor TProviderLink.Create(AProvider: TBaseDNSProvider);
begin
  inherited Create;
  FProvider := AProvider;
  FLock := TCriticalSection.Create;
end;

destructor TProviderLink.Destroy;
begin
  FProvider.Free;
  FLock.Free;
  inherited;
end;

procedure TProviderLink.Use(const AWork: TProc<TBaseDNSProvider>);
begin
  FLock.Enter;
  try
    AWork(FProvider);
  finally
    FLock.Leave;
  end;
end;

// Both in the main thread
procedure TProviderLink.Close;
begin
  FClosed := True;
end;

function TProviderLink.IsClosed: Boolean;
begin
  Result := FClosed;
end;

const
  // The names of the secrets in the key store, and where older versions had them in the INI file
  SecretPrefix = 'DNSEditor.';
  Secrets: array [0 .. 7, 0 .. 1] of string = (('Azure', 'ClientSecret'), ('Bunny', 'ApiKey'), ('Cloudflare', 'ApiKey'),
    ('DigitalOcean', 'ApiKey'), ('Google', 'ApiKey'), ('Route53', 'ApiKey'), ('Ubiquiti', 'ApiKey'), ('Vultr', 'ApiKey'));

function SecretSection(AType: TDNSProviderType): string;
const
  Sections: array [TDNSProviderType] of string = ('Azure', 'Bunny', 'Cloudflare', 'DigitalOcean', 'Google', 'Route53', 'Ubiquiti', 'Vultr');
begin
  Result := Sections[AType];
end;

procedure TMainForm.FormCreate(Sender: TObject);
begin
  FZones := TObjectList<TDNSZone>.Create(True);
  FRecords := TObjectList<TDNSRecord>.Create(True);

  FProvider := nil;

  InitializeRecordTypes;
  InitializeProviders;

  // Load saved settings but DO NOT activate provider
  LoadApiKey;
end;

procedure TMainForm.FormDestroy(Sender: TObject);
begin
  SetProvider(nil);
  FreeAndNil(FEditingRecord);
  FreeAndNil(FZones);
  FreeAndNil(FRecords);
end;

// What a task of the former provider still brings is not shown any more
procedure TMainForm.SetProvider(AProvider: TBaseDNSProvider);
begin
  if FProvider <> nil then
    FProvider.Close;
  FProvider := nil;
  if AProvider <> nil then
    FProvider := TProviderLink.Create(AProvider);
end;

// AWork runs in a thread and must not touch the form; ADone runs in the main thread after it
procedure TMainForm.RunTask(const AFailed: string; const AWork: TProc<TBaseDNSProvider>; const ADone: TProc);
var
  Link: IProviderLink;
begin
  Link := FProvider;
  if Link = nil then
    Exit;

  TTask.Run(
    procedure
    var
      Error: string;
    begin
      Error := '';
      try
        Link.Use(AWork);
      except
        on E: Exception do
          Error := IfThen(E.Message <> '', E.Message, E.ClassName);
      end;

      TThread.Queue(nil,
        procedure
        begin
          if Link.IsClosed then
            Exit;                    // the form is gone, or has another provider
          ClearStatus;
          if Error <> '' then
            ShowError(AFailed + ': ' + Error)
          else
            ADone();
        end);
    end);
end;

function TMainForm.ProviderNameToType(const AName: string): TDNSProviderType;
begin
  if SameText(AName, 'Vultr') then
    Result := dpVultr
  else if SameText(AName, 'Azure') then
    Result := dpAzure
  else if SameText(AName, 'DigitalOcean') then
    Result := dpDigitalOcean
  else if SameText(AName, 'Bunny.net') then
    Result := dpBunny
  else if SameText(AName, 'AWS Route 53') then
    Result := dpRoute53
  else if SameText(AName, 'Google DNS') then
    Result := dpGoogle
  else if SameText(AName, 'Ubiquiti') then
    Result := dpUbiquiti
  else if SameText(AName, 'Cloudflare') then
    Result := dpCloudflare
  else
    Result := dpDigitalOcean;
end;

procedure TMainForm.InitializeProviders;
begin
  if Assigned(ProviderComboBox) then
  begin
    ProviderComboBox.Items.Clear;
    ProviderComboBox.Items.Add('DigitalOcean');
    ProviderComboBox.Items.Add('Vultr');
    ProviderComboBox.Items.Add('Azure');
    ProviderComboBox.Items.Add('Bunny.net');
    ProviderComboBox.Items.Add('AWS Route 53');
    ProviderComboBox.Items.Add('Google DNS');
    ProviderComboBox.Items.Add('Cloudflare');
    ProviderComboBox.ItemIndex := 0;
  end;

  FCurrentProviderType := dpDigitalOcean;
  UpdateAuthFieldVisibility;
end;

procedure TMainForm.UpdateAuthFieldVisibility;
var
  IsAzure: Boolean;
begin
  IsAzure := FCurrentProviderType = dpAzure;

  // DigitalOcean/Vultr: API key only
  ApiKeyEdit.Visible := not IsAzure;

  AzureLayout.Visible := (FCurrentProviderType = dpAzure);
  AzureLayout.Height :=  AzureResourceGroupEdit.Position.Y + 40;

  // Force FMX to recalc vertical stacking:
//  SetupLayout.Realign;
  SetupScrollBox.RealignContent;


  if FCurrentProviderType = dpDigitalOcean then
    SetupTitle.Text := 'DigitalOcean API Setup'
  else if FCurrentProviderType = dpVultr then
    SetupTitle.Text := 'Vultr API Setup'
  else if FCurrentProviderType = dpBunny then
    SetupTitle.Text := 'Bunny.net Setup'
  else if FCurrentProviderType = dpCloudflare then
    SetupTitle.Text := 'Cloudflare Setup'
  else if FCurrentProviderType = dpGoogle then
    SetupTitle.Text := 'Google Setup'
  else if FCurrentProviderType = dpRoute53 then
    SetupTitle.Text := 'Amazon Route 53 Setup'
  else if FCurrentProviderType = dpUbiquiti then
    SetupTitle.Text := 'Ubiquiti Setup'
  else
    SetupTitle.Text := 'Azure DNS API Setup';

    SetupScrollBox.Height := btnCancelSetup.Position.Y + btnCancelSetup.Height - SetupScrollBox.Position.Y;
    SetupPanel.Height := (SetupScrollBox.Height + 40);

end;

function TMainForm.CreateProviderFromCurrentSettings: Boolean;
var
  Provider: TBaseDNSProvider;
begin
  Provider := nil;

  case FCurrentProviderType of
    dpDigitalOcean:
      Provider := TDigitalOceanDNSProvider.Create(ApiKeyEdit.Text);

    dpVultr:
      Provider := TVultrDNSProvider.Create(ApiKeyEdit.Text, '');
    dpBunny:
      Provider := TBunnyDNSProvider.Create(ApiKeyEdit.Text, '');
    dpCloudflare:
      Provider := TCloudflareDNSProvider.Create(ApiKeyEdit.Text, '');
    dpGoogle:
      Provider := TGoogleDNSProvider.Create(ApiKeyEdit.Text, '');
    dpAzure:
      Provider := TAzureDNSProvider.Create(
        AzureTenantIdEdit.Text,
        AzureClientIdEdit.Text,
        AzureClientSecretEdit.Text,
        AzureSubscriptionIdEdit.Text,
        AzureResourceGroupEdit.Text
      );
  end;

  SetProvider(Provider);
  Result := Provider <> nil;
end;

function TMainForm.GetApiKeyPath: string;
begin
  Result := TPath.Combine(TPath.GetHomePath, 'digitalocean_dns_config.ini');
end;

// Older versions had the keys in the INI file, where anything that runs can read them
procedure TMainForm.MigrateStoredCredentials;
var
  Ini: TIniFile;
  I: Integer;
  Value: string;
begin
  if not FileExists(GetApiKeyPath) then
    Exit;
  Ini := TIniFile.Create(GetApiKeyPath);
  try
    for I := 0 to High(Secrets) do
    begin
      Value := Ini.ReadString(Secrets[I, 0], Secrets[I, 1], '');
      if Value <> '' then
      begin
        TApiKeyStore.GetInstance.SaveApiKey(SecretPrefix + Secrets[I, 0], Value);
        // Out of the file only when it can be read back
        if TApiKeyStore.GetInstance.LoadApiKey(SecretPrefix + Secrets[I, 0]) <> Value then
          raise EApiKeyStore.Create('The key store did not keep a key');
      end;
      if Ini.ValueExists(Secrets[I, 0], Secrets[I, 1]) then
        Ini.DeleteKey(Secrets[I, 0], Secrets[I, 1]);
    end;
  finally
    FreeAndNil(Ini);
  end;
end;

procedure TMainForm.LoadApiKey;
var
  Ini: TIniFile;
  ProviderName: string;
begin
  try
    MigrateStoredCredentials;
  except
    on E: Exception do
      ShowError('The stored keys could not be moved to the key store: ' + E.Message);
  end;

  if not FileExists(GetApiKeyPath) then
  begin
    ProviderComboBox.ItemIndex := -1;
    ShowSetupPanel;
    Exit;
  end;

  Ini := TIniFile.Create(GetApiKeyPath);
  try
    ProviderName := Ini.ReadString('General', 'Provider', '');

    // No provider saved → force user to choose
    if ProviderName = '' then
    begin
      ProviderComboBox.ItemIndex := -1;
      ShowSetupPanel;
      Exit;
    end;

    // Set dropdown
    FCurrentProviderType := ProviderNameToType(ProviderName);
    ProviderComboBox.ItemIndex := ProviderComboBox.Items.IndexOf(FCurrentProviderType.ToServiceName);

    // Load saved credentials
    LoadStoredCredentialsForCurrentProvider;

    // Important:
    // We DO NOT create the provider here.
    // We DO NOT load zones here.
    // User must hit Save manually to activate it.

    // Instead, show setup panel so user can confirm or change settings
    ShowSetupPanel;

  finally
    Ini.Free;
  end;
end;



procedure TMainForm.SaveApiKey;
var
  Ini: TIniFile;
  Secret: string;
begin
  Ini := TIniFile.Create(GetApiKeyPath);
  try
    Ini.WriteString('General', 'Provider', FCurrentProviderType.ToServiceName);

    if FCurrentProviderType = dpAzure then
    begin
      Ini.WriteString('Azure', 'TenantId',       AzureTenantIdEdit.Text);
      Ini.WriteString('Azure', 'ClientId',       AzureClientIdEdit.Text);
      Ini.WriteString('Azure', 'SubscriptionId', AzureSubscriptionIdEdit.Text);
      Ini.WriteString('Azure', 'ResourceGroup',  AzureResourceGroupEdit.Text);
      Secret := AzureClientSecretEdit.Text;
    end
    else
      Secret := ApiKeyEdit.Text;
    TApiKeyStore.GetInstance.SaveApiKey(SecretPrefix + SecretSection(FCurrentProviderType), Secret);
  finally
    Ini.Free;
  end;
end;

procedure TMainForm.ProviderComboBoxChange(Sender: TObject);
begin
  case ProviderComboBox.ItemIndex of
    0: FCurrentProviderType := dpDigitalOcean;  //DigitalOcean
    1: FCurrentProviderType := dpVultr; // Vultr
    2: FCurrentProviderType := dpAzure; // Azure
    3: FCurrentProviderType := dpBunny; // Bunny.net
    4: FCurrentProviderType := dpRoute53; // AWS Route 53
    5: FCurrentProviderType := dpGoogle; //  Google DNS
    6: FCurrentProviderType := dpCloudflare;//  Cloudflare
    7: FCurrentProviderType := dpUbiquiti;//  Cloudflare
  else
    FCurrentProviderType := dpDigitalOcean;
  end;

  UpdateAuthFieldVisibility;
  LoadStoredCredentialsForCurrentProvider;
end;


procedure TMainForm.LoadStoredCredentialsForCurrentProvider;
var
  Ini: TIniFile;
  Secret: string;
begin
  Secret := '';
  try
    Secret := TApiKeyStore.GetInstance.LoadApiKey(SecretPrefix + SecretSection(FCurrentProviderType));
  except
    on E: Exception do
      ShowError('The stored key could not be read: ' + E.Message);
  end;

  if FCurrentProviderType <> dpAzure then
  begin
    ApiKeyEdit.Text := Secret;
    Exit;
  end;

  Ini := TIniFile.Create(GetApiKeyPath);
  try
    AzureTenantIdEdit.Text       := Ini.ReadString('Azure', 'TenantId', '');
    AzureClientIdEdit.Text       := Ini.ReadString('Azure', 'ClientId', '');
    AzureClientSecretEdit.Text   := Secret;
    AzureSubscriptionIdEdit.Text := Ini.ReadString('Azure', 'SubscriptionId', '');
    AzureResourceGroupEdit.Text  := Ini.ReadString('Azure', 'ResourceGroup', '');
  finally
    FreeAndNil(Ini);
  end;
end;


procedure TMainForm.ShowSetupPanel;
begin
  SetupPanel.Position.Y := -SetupPanel.Height;
  SetupPanel.Visible := True;
  SetupPanel.BringToFront;

  SlideIn.Parent := SetupPanel;
  SlideIn.StartValue := -SetupPanel.Height;
  SlideIn.StopValue := (Height - SetupPanel.Height) / 2;
  SlideIn.Start;
end;

procedure TMainForm.DoHideSetupPanel(Sender: TObject);
begin
  SetupPanel.Visible := False;
end;

procedure TMainForm.HideSetupPanel;
begin
  SlideOut.Parent := SetupPanel;
  SlideOut.StartValue := SetupPanel.Position.Y;
  SlideOut.StopValue := -SetupPanel.Height;
  SlideOut.OnFinish := DoHideSetupPanel;
  SlideOut.Start;
end;

procedure TMainForm.btnSaveApiKeyClick(Sender: TObject);
begin
  // Validate fields for the chosen provider
  case FCurrentProviderType of
    dpDigitalOcean, dpVultr:
      if Trim(ApiKeyEdit.Text) = '' then
      begin
        ShowError('Please enter an API key.');
        Exit;
      end;

    dpAzure:
    begin
      if Trim(AzureTenantIdEdit.Text) = '' then
      begin
        ShowError('Enter Azure Tenant ID.');
        Exit;
      end;
      if Trim(AzureClientIdEdit.Text) = '' then
      begin
        ShowError('Enter Azure Client ID.');
        Exit;
      end;
      if Trim(AzureClientSecretEdit.Text) = '' then
      begin
        ShowError('Enter Azure Client Secret.');
        Exit;
      end;
      if Trim(AzureSubscriptionIdEdit.Text) = '' then
      begin
        ShowError('Enter Azure Subscription ID.');
        Exit;
      end;
      if Trim(AzureResourceGroupEdit.Text) = '' then
      begin
        ShowError('Enter Azure Resource Group.');
        Exit;
      end;
    end;
  end;

  try
    SaveApiKey;
  except
    // It can be used all the same, for as long as the program runs
    on E: Exception do
      ShowError('The key could not be stored: ' + E.Message);
  end;

  // create correct provider
  if not CreateProviderFromCurrentSettings then
  begin
    ShowError('Unable to create provider with current settings');
    Exit;
  end;

  // close setup panel
  HideSetupPanel;

  // Reload zones from the new provider
  LoadZones;
end;


procedure TMainForm.btnCancelSetupClick(Sender: TObject);
begin
  if FProvider = nil then
    Application.Terminate
  else
    HideSetupPanel;
end;

procedure TMainForm.InitializeRecordTypes;
var
  RecType: TDNSRecordType;
begin
  cmbRecordType.Items.Clear;
  RecordTypeFilter.Items.Clear;

  RecordTypeFilter.Items.Add('All Types');

  for RecType := Low(TDNSRecordType) to High(TDNSRecordType) do
  begin
    cmbRecordType.Items.Add(RecType.ToLongString);
    RecordTypeFilter.Items.Add(RecType.ToString);
  end;

  RecordTypeFilter.ItemIndex := 0;
end;

procedure TMainForm.LoadZones;
var
  Zones: TObjectList<TDNSZone>;
begin
  if FProvider = nil then Exit;

  SetStatus('Loading zones...', True);
  Zones := nil;

  RunTask('Failed to load zones',
    procedure(AProvider: TBaseDNSProvider)
    begin
      Zones := AProvider.ListZones;
    end,
    procedure
    var
      Item: TListViewItem;
      Zone: TDNSZone;
    begin
      ZonesList.Items.Clear;
      FreeAndNil(FZones);
      FZones := Zones;
      for Zone in FZones do
      begin
        Item := ZonesList.Items.Add;
        Item.Text := Zone.Domain;
        Item.Detail := Format('Created: %s', [DateTimeToStr(Zone.CreatedAt)]);
        Item.ButtonText := 'Manage';
      end;
      SetStatus(Format('Loaded %d zones', [FZones.Count]));
    end);
end;

procedure TMainForm.ShowZoneAddPanel;
begin
  edtZoneDomain.Text := '';
  ZoneAddPanel.Position.Y := -ZoneAddPanel.Height;
  ZoneAddPanel.Visible := True;
  ZoneAddPanel.BringToFront;

  SlideIn.Parent := ZoneAddPanel;
  SlideIn.StartValue := -ZoneAddPanel.Height;
  SlideIn.StopValue := (Height - ZoneAddPanel.Height) / 2;
  SlideIn.Start;

  edtZoneDomain.SetFocus;
end;

procedure TMainForm.DoHideZoneAddPanel(Sender: TObject);
begin
  ZoneAddPanel.Visible := False;
end;

procedure TMainForm.HideZoneAddPanel;
begin
  SlideOut.Parent := ZoneAddPanel;
  SlideOut.StartValue := ZoneAddPanel.Position.Y;
  SlideOut.StopValue := -ZoneAddPanel.Height;
  SlideOut.OnFinish := DoHideZoneAddPanel;
  SlideOut.Start;
end;

procedure TMainForm.btnAddZoneClick(Sender: TObject);
begin
  ShowZoneAddPanel;
end;

procedure TMainForm.btnSaveZoneClick(Sender: TObject);
var
  DomainName: string;
begin
  DomainName := Trim(edtZoneDomain.Text);
  if DomainName = '' then
  begin
    ShowError('Please enter a domain name');
    Exit;
  end;

  SetStatus('Creating zone...', True);
  HideZoneAddPanel;

  RunTask('Failed to create zone',
    procedure(AProvider: TBaseDNSProvider)
    begin
      AProvider.CreateZone(DomainName).Free;
    end,
    procedure
    begin
      SetStatus('Zone created successfully');
      LoadZones;
    end);
end;

procedure TMainForm.btnCancelZoneClick(Sender: TObject);
begin
  HideZoneAddPanel;
end;

procedure TMainForm.ZonesListItemClick(const Sender: TObject;
  const AItem: TListViewItem);
begin
  if (AItem <> nil) and (AItem.Index < FZones.Count) then
    LoadRecords(FZones[AItem.Index].Domain);
end;

procedure TMainForm.btnDeleteZoneClick(Sender: TObject);
var
  ZoneName: string;
begin
  if (ZonesList.Selected = nil) or (ZonesList.Selected.Index >= FZones.Count) then
  begin
    ShowError('Please select a zone to delete');
    Exit;
  end;

  // Taken now: the list may be another by the time of the answer
  ZoneName := FZones[ZonesList.Selected.Index].Domain;

  TDialogService.MessageDialog(Format('Are you sure you want to delete the zone %s and all its records?', [ZoneName]),
    TMsgDlgType.mtConfirmation, [TMsgDlgBtn.mbYes, TMsgDlgBtn.mbNo],
    TMsgDlgBtn.mbNo, 0,
    procedure(const AResult: TModalResult)
    begin
      if AResult <> mrYes then
        Exit;
      SetStatus('Deleting zone...', True);
      RunTask('Failed to delete zone',
        procedure(AProvider: TBaseDNSProvider)
        begin
          if not AProvider.DeleteZone(ZoneName) then
            raise EDNSException.Create('The provider did not delete it');
        end,
        procedure
        begin
          SetStatus('Zone deleted successfully');
          LoadZones;
        end);
    end);
end;

procedure TMainForm.btnBackToZonesClick(Sender: TObject);
begin
  TabControl.ActiveTab := TabZones;
end;

procedure TMainForm.LoadRecords(const AZone: string);
var
  Records: TObjectList<TDNSRecord>;
  Zone: string;
begin
  if FProvider = nil then Exit;

  Zone := AZone;
  FCurrentZone := Zone;
  CurrentZoneLabel.Text := 'Zone: ' + Zone;
  SetStatus('Loading records for ' + Zone + '...', True);

  // Those of another zone must not stand under this one's name, where they could be edited
  RecordsList.Items.Clear;
  FRecords.Clear;
  Records := nil;

  RunTask('Failed to load records',
    procedure(AProvider: TBaseDNSProvider)
    begin
      Records := AProvider.ListRecords(Zone);
    end,
    procedure
    begin
      if Zone <> FCurrentZone then
      begin
        FreeAndNil(Records);         // another zone was chosen in the meantime
        Exit;
      end;
      RecordsList.Items.Clear;
      FreeAndNil(FRecords);
      FRecords := Records;
      FilterRecords;
      TabControl.ActiveTab := TabRecords;
      SetStatus(Format('Loaded %d records', [FRecords.Count]));
    end);
end;

procedure TMainForm.ShowRecordItem(ARecord: TDNSRecord);
var
  Item: TListViewItem;
begin
  Item := RecordsList.Items.Add;
  Item.Text := Format('%s %s.%s', [ARecord.RecordType.ToString, ARecord.Name, FCurrentZone]);
  Item.Detail := Format('Value: %s | TTL: %d', [ARecord.Value, ARecord.TTL]);
  Item.TagObject := ARecord;
end;

// The list shows only some of FRecords when there is a filter, so an index is of no use
function TMainForm.SelectedRecord: TDNSRecord;
begin
  Result := nil;
  if RecordsList.Selected <> nil then
    Result := TListViewItem(RecordsList.Selected).TagObject as TDNSRecord;
end;

procedure TMainForm.btnRefreshRecordsClick(Sender: TObject);
begin
  if FCurrentZone <> '' then
    LoadRecords(FCurrentZone);
end;

procedure TMainForm.btnRefreshZonesClick(Sender: TObject);
begin
  LoadZones;
end;

procedure TMainForm.btnAddRecordClick(Sender: TObject);
begin
  ShowRecordEditPanel(nil);
end;

procedure TMainForm.btnEditRecordClick(Sender: TObject);
begin
  if SelectedRecord = nil then
  begin
    ShowError('Please select a record to edit');
    Exit;
  end;

  ShowRecordEditPanel(SelectedRecord);
end;

procedure TMainForm.btnDeleteRecordClick(Sender: TObject);
var
  Chosen: TDNSRecord;
  RecordId, Zone: string;
begin
  Chosen := SelectedRecord;
  if Chosen = nil then
  begin
    ShowError('Please select a record to delete');
    Exit;
  end;

  // Taken now: the list may be another by the time of the answer
  RecordId := Chosen.Id;
  Zone := FCurrentZone;

  TDialogService.MessageDialog(Format('Are you sure you want to delete this record of %s?'#13#10#13#10'%s  %s'#13#10'%s',
      [Zone, Chosen.RecordType.ToString, Chosen.Name, Chosen.Value]),
    TMsgDlgType.mtConfirmation, [TMsgDlgBtn.mbYes, TMsgDlgBtn.mbNo],
    TMsgDlgBtn.mbNo, 0,
    procedure(const AResult: TModalResult)
    begin
      if AResult <> mrYes then
        Exit;
      SetStatus('Deleting record...', True);
      RunTask('Failed to delete record',
        procedure(AProvider: TBaseDNSProvider)
        begin
          if not AProvider.DeleteRecord(Zone, RecordId) then
            raise EDNSException.Create('The provider did not delete it');
        end,
        procedure
        begin
          SetStatus('Record deleted successfully');
          if Zone = FCurrentZone then
            LoadRecords(Zone);
        end);
    end);
end;

procedure TMainForm.ShowRecordEditPanel(ARecord: TDNSRecord);
begin
  FreeAndNil(FEditingRecord);
  if ARecord <> nil then
    FEditingRecord := ARecord.Clone;     // the list may be loaded again while the panel is open

  if ARecord = nil then
  begin
    RecordEditTitle.Text := 'Add New Record';
    edtRecordName.Text := '';
    cmbRecordType.ItemIndex := 0;
    edtRecordValue.Text := '';
    edtRecordTTL.Text := '3600';
    edtRecordPriority.Text := '10';
    edtRecordWeight.Text := '0';
    edtRecordPort.Text := '0';
    edtRecordFlags.Text := '0';
    edtRecordTag.Text := '';
  end
  else
  begin
    RecordEditTitle.Text := 'Edit Record';
    edtRecordName.Text := ARecord.Name;
    cmbRecordType.ItemIndex := Ord(ARecord.RecordType);
    edtRecordValue.Text := ARecord.Value;
    edtRecordTTL.Text := IntToStr(ARecord.TTL);
    edtRecordPriority.Text := IntToStr(ARecord.Priority);
    edtRecordWeight.Text := IntToStr(ARecord.Weight);
    edtRecordPort.Text := IntToStr(ARecord.Port);
    edtRecordFlags.Text := IntToStr(ARecord.Flags);
    edtRecordTag.Text := ARecord.Tag;
  end;

  UpdateRecordFieldsVisibility;

  RecordEditPanel.Position.Y := -RecordEditPanel.Height;
  RecordEditPanel.Visible := True;
  RecordEditPanel.BringToFront;

  SlideIn.Parent := RecordEditPanel;
  SlideIn.StartValue := -RecordEditPanel.Height;
  SlideIn.StopValue := (Height - RecordEditPanel.Height) / 2;
  SlideIn.Start;
end;

procedure TMainForm.DoHideRecordEditPanel(Sender: TObject);
begin
  RecordEditPanel.Visible := False;
end;

procedure TMainForm.HideRecordEditPanel;
begin
  SlideOut.Parent := RecordEditPanel;
  SlideOut.StartValue := RecordEditPanel.Position.Y;
  SlideOut.StopValue := -RecordEditPanel.Height;
  SlideOut.OnFinish := DoHideRecordEditPanel;
  SlideOut.Start;
end;

procedure TMainForm.cmbRecordTypeChange(Sender: TObject);
begin
  UpdateRecordFieldsVisibility;
end;

procedure TMainForm.UpdateRecordFieldsVisibility;
var
  RecType: TDNSRecordType;
begin
  if cmbRecordType.ItemIndex >= 0 then
  begin
    RecType := TDNSRecordType(cmbRecordType.ItemIndex);

    lblRecordPriority.Visible := RecType.RequiresPriority;
    edtRecordPriority.Visible := RecType.RequiresPriority;

    lblRecordWeight.Visible := RecType.RequiresWeight;
    edtRecordWeight.Visible := RecType.RequiresWeight;
    lblRecordPort.Visible := RecType.RequiresPort;
    edtRecordPort.Visible := RecType.RequiresPort;

    lblRecordFlags.Visible := RecType.RequiresFlags;
    edtRecordFlags.Visible := RecType.RequiresFlags;
    lblRecordTag.Visible := RecType.RequiresTag;
    edtRecordTag.Visible := RecType.RequiresTag;

    edtRecordValue.TextPrompt := RecType.GetExampleValue;

    RecordEditLayout.Height := btnCancelRecord.Position.Y + btnCancelRecord.Height + 10;
    RecordEditPanel.Height := Min(577, RecordEditLayout.Height + 40);
  end;
end;

procedure TMainForm.btnSaveRecordClick(Sender: TObject);
var
  NewRecord: TDNSRecord;
  IsNew: Boolean;
  Zone: string;
begin
  if FProvider = nil then
    Exit;

  NewRecord := TDNSRecord.Create;
  try
    IsNew := FEditingRecord = nil;

    if not IsNew then
      NewRecord.Id := FEditingRecord.Id;

    NewRecord.Name := Trim(edtRecordName.Text);
    NewRecord.RecordType := TDNSRecordType(cmbRecordType.ItemIndex);
    NewRecord.Value := Trim(edtRecordValue.Text);
    NewRecord.TTL := StrToIntDef(edtRecordTTL.Text, 3600);
    NewRecord.Priority := StrToIntDef(edtRecordPriority.Text, 10);
    NewRecord.Weight := StrToIntDef(edtRecordWeight.Text, 0);
    NewRecord.Port := StrToIntDef(edtRecordPort.Text, 0);
    NewRecord.Flags := StrToIntDef(edtRecordFlags.Text, 0);
    NewRecord.Tag := Trim(edtRecordTag.Text);

    if not NewRecord.RecordType.ValidateValue(NewRecord.Value) then
    begin
      ShowError('Invalid value for record type ' + NewRecord.RecordType.ToString);
      Exit;
    end;

    Zone := FCurrentZone;
    SetStatus('Saving record...', True);
    HideRecordEditPanel;

    // From here on the record is the task's, which frees it
    var Saved := NewRecord;
    NewRecord := nil;
    RunTask('Failed to save record',
      procedure(AProvider: TBaseDNSProvider)
      begin
        try
          if IsNew then
            AProvider.CreateRecord(Zone, Saved).Free
          else if not AProvider.UpdateRecord(Zone, Saved) then
            raise EDNSException.Create('The provider did not change it');
        finally
          Saved.Free;
        end;
      end,
      procedure
      begin
        if IsNew then
          SetStatus('Record created successfully')
        else
          SetStatus('Record updated successfully');
        if Zone = FCurrentZone then
          LoadRecords(Zone);
      end);
  finally
    NewRecord.Free;
  end;
end;

procedure TMainForm.btnCancelRecordClick(Sender: TObject);
begin
  HideRecordEditPanel;
end;

procedure TMainForm.RecordTypeFilterChange(Sender: TObject);
begin
  FilterRecords;
end;

procedure TMainForm.SearchButtonClick(Sender: TObject);
begin
  FilterRecords;
end;

procedure TMainForm.FilterRecords;
var
  SearchText: string;
  FilterType: TDNSRecordType;
  HasFilter: Boolean;
  Rec: TDNSRecord;
  I: Integer;
begin
  SearchText := LowerCase(Trim(SearchEdit.Text));
  HasFilter := RecordTypeFilter.ItemIndex > 0;

  if HasFilter then
    FilterType := TDNSRecordType(RecordTypeFilter.ItemIndex - 1);

  RecordsList.Items.Clear;

  for I := 0 to FRecords.Count - 1 do
  begin
    Rec := FRecords[I];

    if HasFilter and (Rec.RecordType <> FilterType) then
      Continue;

    if (SearchText <> '') and
       (not ContainsText(LowerCase(Rec.Name), SearchText)) and
       (not ContainsText(LowerCase(Rec.Value), SearchText)) then
      Continue;

    ShowRecordItem(Rec);
  end;
end;

procedure TMainForm.SetStatus(const AMessage: string; AShowActivity: Boolean);
begin
  StatusLabel.Text := AMessage;
  ActivityIndicator.Visible := AShowActivity;
  ActivityIndicator.Enabled := AShowActivity;
end;

procedure TMainForm.ClearStatus;
var
  Link: IProviderLink;
  Count: Integer;
begin
  ActivityIndicator.Visible := False;
  ActivityIndicator.Enabled := False;

  Link := FProvider;
  if Link = nil then
    Exit;
  Inc(FStatusCount);
  Count := FStatusCount;

  TThread.CreateAnonymousThread(
    procedure
    begin
      Sleep(3000);
      TThread.Queue(nil,
        procedure
        begin
          // Not when the form is gone, or a later message has its own time
          if not Link.IsClosed and (Count = FStatusCount) and not ActivityIndicator.Visible then
            StatusLabel.Text := '';
        end);
    end).Start;
end;

procedure TMainForm.ShowError(const AMessage: string);
begin
  TDialogService.ShowMessage(AMessage);
  SetStatus('Error: ' + AMessage);
end;

{ TDNSProvierTypeHelper }

function TDNSProvierTypeHelper.ToServiceName: string;
begin
  case Self of
    dpDigitalOcean: Result := 'DigitalOcean';
    dpVultr:        Result := 'Vultr';
    dpAzure:        Result := 'Azure';
    dpBunny:        Result := 'Bunny.net';
    dpRoute53:      Result := 'AWS Route 53';
    dpGoogle:       Result := 'Google DNS';
    dpCloudflare:   Result := 'Cloudflare';
    dpUbiquiti:     Result := 'Ubiquiti';
  else
    Result := 'DigitalOcean';
  end;
end;

end.
