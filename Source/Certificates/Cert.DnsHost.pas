unit Cert.DnsHost;

// THE COMPANY THAT KEEPS A DOMAIN'S DNS RECORDS, through its API and a key the person made
// there. The DNS.* units speak to it; here is only what a server wants of it: a few records
// set, and taken away again.
//
// Which company that is, the domain's name servers tell. Nothing is changed or removed that this did not make: a record is ours when
// this run made it, or, for one that must change with time (MTA-STS), when it says so itself.
//
// Its calls block, so it is for a thread. On Linux it needs libcurl.

interface

uses
  System.SysUtils, System.Generics.Collections, DNS.Base;

type
  EDnsHost = class(Exception);
  EDnsHostAway = class(EDnsHost);      // it did not answer, or not as itself; the next try may do

  // It takes a CAA record with an authority's name only.
  EDnsHostPlain = class(EDnsHost);

  TDnsHost = class
  strict private type
    TMade = record
      Zone, Id: string;
    end;
  strict private
    FProvider: TBaseDNSProvider;
    FCompany: string;
    FWhole: Boolean;             // it calls a record by its whole name
    FTop: string;                // what it calls the domain itself, when not
    FZones: TArray<string>;
    FMade: TList<TMade>;
    function Failure(E: Exception): EDnsHost;
    function IsIt(ARecord: TDNSRecord; const AName, AZone: string; AKind: TDNSRecordType): Boolean;
    function Put(const AName: string; AKind: TDNSRecordType; const AValue: string; ATtl: Integer; APriority: Integer = 0): TMade;
    function ReadValues(const AName: string; AKind: TDNSRecordType): TArray<string>;
    function PutOnce(const AKind, AName, AValue, AOurs: string): Boolean;
    function Change(const AName, AOurs, AValue: string): Boolean;
    function Values(const AName: string; AKind: TDNSRecordType): TArray<string>;
  public
    // AUrl: another address for the API, for a test.
    constructor Create(const ACompany, AKey: string; const AUrl: string = '');
    destructor Destroy; override;
    // The domain at the company a name is in; raises when there is none.
    function ZoneOf(const AName: string): string;
    // One that Clear takes away.
    procedure PutText(const AName, AText: string);
    // One that stays. False when it is there already; raises when the name leads elsewhere.
    function PutAddress(const AName, AAddress: string): Boolean;
    // The same for any of a mail domain's: 'A', 'AAAA', 'MX' ('10 mail.example.com'), 'TXT' or
    // 'CAA' ('0 issue "letsencrypt.org"'). Several texts may stand
    // under a name, but not two that begin alike ('v=spf1 '), nor two keys. AOurs: a text that begins with it is
    // ours, and gets the new value.
    function PutRecord(const AKind, AName, AValue: string; const AOurs: string = ''): Boolean;
    // True when all are gone.
    function Clear: Boolean;
  end;

function DnsHostCompanies: TArray<string>;
// The company whose name servers these are; '' when it is none that is known here. It may be one that is not
// among DnsHostCompanies: then the records cannot be set from here.
function DnsHostOf(const AServers: TArray<string>): string;

implementation

uses
  System.JSON, System.StrUtils, DNS.Vultr, DNS.Cloudflare, DNS.DigitalOcean, DNS.Bunny, LibIO.Sockets;

type
  TVultr = class(TVultrDNSProvider)
  public
    procedure GoTo_(const AUrl: string);
    procedure WaitLess;
    // A DKIM key is longer than the 255 the library lets through. Vultr takes it whole and cuts it itself.
    function ValidateRecord(ARecord: TDNSRecord): Boolean; override;
  end;

  TCloudflare = class(TCloudflareDNSProvider)
  protected
    procedure CheckResponse; override;
    function ParseRecord(AJson: TJSONObject): TDNSRecord; override;
    function RecordToJSON(ARecord: TDNSRecord): TJSONObject; override;
  public
    constructor Create(const AKey, AUrl: string); reintroduce;
  end;

  TDigitalOcean = class(TDigitalOceanDNSProvider)
  protected
    function ParseRecord(AJson: TJSONObject): TDNSRecord; override;
    function RecordToJSON(ARecord: TDNSRecord): TJSONObject; override;
  public
    constructor Create(const AKey, AUrl: string); reintroduce;
  end;

  TBunny = class(TBunnyDNSProvider)
  protected
    function ParseRecord(AJson: TJSONObject): TDNSRecord; override;
    function RecordToJSON(ARecord: TDNSRecord): TJSONObject; override;
  public
    constructor Create(const AKey, AUrl: string); reintroduce;
    function ValidateRecord(ARecord: TDNSRecord): Boolean; override;
  end;

const
  Proxied = 'proxied';          // in the Tag of an address, which has none

// '0 issue "letsencrypt.org"' in its parts.
procedure SplitCaa(const AText: string; out AFlags: Integer; out ATag, AValue: string);
var
  Parts: TArray<string>;
begin
  Parts := AText.Split([' '], 3);
  if Length(Parts) < 3 then
    raise EDNSException.Create('That is no CAA record');
  AFlags := StrToIntDef(Parts[0], 0);
  ATag := Parts[1];
  AValue := AText.Substring(AText.IndexOf('"')).Trim(['"']);
end;

function JoinCaa(ARecord: TDNSRecord): string;
begin
  Result := Format('%d %s "%s"', [ARecord.Flags, ARecord.Tag, ARecord.Value.Trim(['"', '.'])]);
end;

// A text without the quotes that it has in a zone file.
function Bare(const AText: string): string;
begin
  Result := AText.Replace('" "', '').Replace('"', '');
end;

// The library takes a kind it does not know for an address.
procedure NotAnAddress(ARecord: TDNSRecord; AJson: TJSONObject; const AField, AAddress: string);
var
  Kind: string;
begin
  if (ARecord.RecordType = drtA) and not (AJson.TryGetValue<string>(AField, Kind) and SameText(Kind, AAddress)) then
    ARecord.RecordType := drtSOA;
end;

procedure Swap(AJson: TJSONObject; const AName, AValue: string);
begin
  AJson.RemovePair(AName).Free;
  AJson.AddPair(AName, AValue);
end;

procedure TVultr.GoTo_(const AUrl: string);
begin
  FRestClient.BaseURL := AUrl;
end;

procedure TVultr.WaitLess;
begin
  FRestRequest.ConnectTimeout := 10000;         // it is 30 s, and there are several tries
end;

function TVultr.ValidateRecord(ARecord: TDNSRecord): Boolean;
begin
  Result := (ARecord.RecordType in [drtTXT, drtCAA]) or inherited;       // Vultr has a CAA's parts in its value
end;

constructor TCloudflare.Create(const AKey, AUrl: string);
begin
  inherited Create(AKey);
  if AUrl <> '' then
    FRestClient.BaseURL := AUrl;
  FRestRequest.ConnectTimeout := 10000;
end;

// It says what is wrong in a list, and calls a key that is none a bad request.
procedure TCloudflare.CheckResponse;
var
  Answer, One: TJSONValue;
  List: TJSONArray;
  Code: Integer;
  Text, Said: string;
  Key: Boolean;
begin
  if FRestResponse.StatusCode < 400 then
    Exit;
  Said := '';
  Key := FRestResponse.StatusCode = 401;
  Key := Key or (FRestResponse.StatusCode = 403);
  Answer := TJSONValue.ParseJSONValue(FRestResponse.Content);
  try
    if (Answer is TJSONObject) and Answer.TryGetValue<TJSONArray>('errors', List) then
      for One in List do
      begin
        if One.TryGetValue<string>('message', Text) then
          Said := Said + IfThen(Said <> '', '. ') + Text;
        if One.TryGetValue<Integer>('code', Code) then
          Key := Key or (Code = 6003) or (Code = 9109) or (Code = 10000);
      end;
  finally
    Answer.Free;
  end;
  if Said = '' then
    Said := FRestResponse.StatusText;
  FLastError := Format('HTTP %d: %s', [FRestResponse.StatusCode, Said]);
  if Key then
    raise EDNSAuthException.Create(FLastError);
  raise EDNSAPIException.Create(FLastError);
end;

function TCloudflare.ParseRecord(AJson: TJSONObject): TDNSRecord;
var
  Hidden: Boolean;
begin
  Result := inherited;
  NotAnAddress(Result, AJson, 'type', 'A');
  if Result.RecordType = drtCAA then
    Result.Value := JoinCaa(Result)
  else if AJson.TryGetValue<Boolean>('proxied', Hidden) and Hidden then
    Result.Tag := Proxied;
end;

function TCloudflare.RecordToJSON(ARecord: TDNSRecord): TJSONObject;
var
  Data: TJSONObject;
  Flags: Integer;
  Tag, Text, Cut: string;
begin
  Result := TJSONObject.Create;
  Result.AddPair('name', ARecord.Name);
  Result.AddPair('type', GetRecordTypeString(ARecord.RecordType));
  Result.AddPair('ttl', TJSONNumber.Create(ARecord.TTL));
  case ARecord.RecordType of
    drtCAA:
      begin
        SplitCaa(ARecord.Value, Flags, Tag, Text);
        Data := TJSONObject.Create;
        Result.AddPair('data', Data);
        Data.AddPair('flags', TJSONNumber.Create(Flags));
        Data.AddPair('tag', Tag);
        Data.AddPair('value', Text);
        Exit;
      end;
    drtTXT:
      begin
        // In quotes, and in pieces of 255: that is how it stands in DNS.
        Text := Bare(ARecord.Value);
        Cut := '';
        repeat
          Cut := Cut + IfThen(Cut <> '', ' ') + '"' + Text.Substring(0, 255) + '"';
          Text := Text.Substring(255);
        until Text = '';
        Result.AddPair('content', Cut);
        Exit;
      end;
    drtMX:
      Result.AddPair('priority', TJSONNumber.Create(ARecord.Priority));
    drtA, drtAAAA:
      Result.AddPair('proxied', TJSONBool.Create(False));     // mail cannot go through their web servers
  end;
  Result.AddPair('content', ARecord.Value);
end;

constructor TDigitalOcean.Create(const AKey, AUrl: string);
begin
  inherited Create(AKey);
  if AUrl <> '' then
    FRestClient.BaseURL := AUrl;
  FRestRequest.ConnectTimeout := 10000;
end;

function TDigitalOcean.ParseRecord(AJson: TJSONObject): TDNSRecord;
begin
  Result := inherited;
  NotAnAddress(Result, AJson, 'type', 'A');
  if Result.RecordType = drtCAA then
    Result.Value := JoinCaa(Result);
end;

// It wants a name with its last dot, and a text without quotes.
function TDigitalOcean.RecordToJSON(ARecord: TDNSRecord): TJSONObject;
var
  Flags: Integer;
  Tag, Text: string;
begin
  Result := inherited;
  case ARecord.RecordType of
    drtTXT:
      Swap(Result, 'data', Bare(ARecord.Value));
    drtMX, drtCNAME:
      Swap(Result, 'data', ARecord.Value.TrimRight(['.']) + '.');
    drtCAA:
      begin
        SplitCaa(ARecord.Value, Flags, Tag, Text);
        Swap(Result, 'tag', Tag);
        if not Text.Contains(';') then
          Text := Text + '.';
        Swap(Result, 'data', Text);
      end;
  end;
end;

constructor TBunny.Create(const AKey, AUrl: string);
begin
  inherited Create(AKey);
  if AUrl <> '' then
    FRestClient.BaseURL := AUrl;
  FRestRequest.ConnectTimeout := 10000;
end;

function TBunny.ValidateRecord(ARecord: TDNSRecord): Boolean;
begin
  Result := (ARecord.RecordType in [drtTXT, drtCAA]) or inherited;
end;

// It has numbers for the kinds, which the library writes and does not read.
function TBunny.ParseRecord(AJson: TJSONObject): TDNSRecord;
var
  Kind, Flags: Integer;
  Tag: string;
begin
  Result := inherited;
  Kind := -1;
  AJson.TryGetValue<Integer>('Type', Kind);
  case Kind of
    0: Result.RecordType := drtA;
    1: Result.RecordType := drtAAAA;
    2: Result.RecordType := drtCNAME;
    3: Result.RecordType := drtTXT;
    4: Result.RecordType := drtMX;
    8: Result.RecordType := drtSRV;
    9: Result.RecordType := drtCAA;
    10: Result.RecordType := drtPTR;
    12: Result.RecordType := drtNS;
  else
    Result.RecordType := drtSOA;         // of its own, and nothing that is looked for here
  end;
  if Result.RecordType <> drtCAA then
    Exit;
  if AJson.TryGetValue<Integer>('Flags', Flags) then
    Result.Flags := Flags;
  if AJson.TryGetValue<string>('Tag', Tag) then
    Result.Tag := Tag;
  Result.Value := JoinCaa(Result);
end;

function TBunny.RecordToJSON(ARecord: TDNSRecord): TJSONObject;
var
  Flags: Integer;
  Tag, Text: string;
begin
  Result := inherited;
  if ARecord.RecordType = drtTXT then
    Swap(Result, 'Value', Bare(ARecord.Value))
  else if ARecord.RecordType = drtCAA then
  begin
    SplitCaa(ARecord.Value, Flags, Tag, Text);
    Swap(Result, 'Value', Text);
    Result.AddPair('Flags', TJSONNumber.Create(Flags));
    Result.AddPair('Tag', Tag);
  end;
end;

// Again when the company did not answer, up to three times. AWork must do no harm when it is done twice: what
// did not answer may have been done.
procedure Insist(const AWork: TProc);
const
  Pauses: array [1 .. 2] of Integer = (1000, 3000);
var
  Tried: Integer;
begin
  for Tried := 1 to 3 do
    try
      AWork();
      Exit;
    except
      on EDnsHostAway do
      begin
        if Tried = 3 then
          raise;
        Sleep(Pauses[Tried]);
      end;
    end;
end;

function DnsHostCompanies: TArray<string>;
begin
  Result := ['Vultr', 'Cloudflare', 'DigitalOcean', 'Bunny'];
end;

function DnsHostOf(const AServers: TArray<string>): string;
const
  // Of what the name of a name server ends in. An address of the others is only to be named.
  Known: array [0 .. 16, 0 .. 1] of string = (('vultr.com', 'Vultr'), ('cloudflare.com', 'Cloudflare'), ('digitalocean.com', 'DigitalOcean'),
    ('bunny.net', 'Bunny'), ('azure-dns.com', 'Azure DNS'), ('azure-dns.net', 'Azure DNS'), ('azure-dns.org', 'Azure DNS'),
    ('azure-dns.info', 'Azure DNS'), ('googledomains.com', 'Google Cloud DNS'), ('domaincontrol.com', 'GoDaddy'), ('registrar-servers.com', 'Namecheap'),
    ('gandi.net', 'Gandi'), ('hetzner.com', 'Hetzner'), ('your-server.de', 'Hetzner'), ('ovh.net', 'OVH'), ('linode.com', 'Linode'), ('porkbun.com', 'Porkbun'));
var
  Server, Name, Company: string;
  I: Integer;
begin
  Result := '';
  for Server in AServers do
  begin
    Name := Server.ToLower.TrimRight(['.']);
    Company := '';
    if Name.StartsWith('ns-') and Name.Contains('.awsdns-') then
      Company := 'Amazon Route 53';
    for I := 0 to High(Known) do
      if Name.EndsWith('.' + Known[I, 0]) then
        Company := Known[I, 1];
    if (Company = '') or (Result <> '') and (Company <> Result) then
      Exit('');                  // one that is not known, or two companies: a person must say
    Result := Company;
  end;
end;

constructor TDnsHost.Create(const ACompany, AKey, AUrl: string);
var
  Zones: TObjectList<TDNSZone>;
  Zone: TDNSZone;
begin
  inherited Create;
  Zones := nil;
  FMade := TList<TMade>.Create;
  FCompany := ACompany;
  if not MatchStr(ACompany, DnsHostCompanies) then
    raise EDnsHost.Create('That DNS company is not known here');
  try
    FWhole := ACompany = 'Cloudflare';
    FTop := IfThen(ACompany = 'DigitalOcean', '@');
    if FWhole then
      FProvider := TCloudflare.Create(AKey, AUrl)
    else if ACompany = 'DigitalOcean' then
      FProvider := TDigitalOcean.Create(AKey, AUrl)
    else if ACompany = 'Bunny' then
      FProvider := TBunny.Create(AKey, AUrl)
    else
    begin
      FProvider := TVultr.Create(AKey);
      if AUrl <> '' then
        TVultr(FProvider).GoTo_(AUrl);
      TVultr(FProvider).WaitLess;
    end;
  except
    on E: Exception do
      raise Failure(E);
  end;
  Insist(
    procedure
    begin
      try
        Zones := FProvider.ListZones;
      except
        on E: Exception do
          raise Failure(E);
      end;
    end);
  try
    for Zone in Zones do
      FZones := FZones + [Zone.Domain.ToLower];
  finally
    Zones.Free;
  end;
end;

destructor TDnsHost.Destroy;
begin
  FProvider.Free;
  FMade.Free;
  inherited;
end;

function TDnsHost.Failure(E: Exception): EDnsHost;
begin
  if E is EDNSAuthException then
    Result := EDnsHost.CreateFmt('%s does not accept the access key. It may be wrong, or not allowed from this internet ' +
      'address: %s', [FCompany, E.Message])
  else if E is EDNSException then
    Result := EDnsHost.CreateFmt('%s: %s', [FCompany, E.Message])
  else
    Result := EDnsHostAway.CreateFmt('%s does not answer: %s', [FCompany, E.Message]);
end;

function TDnsHost.ZoneOf(const AName: string): string;
var
  Zone: string;
begin
  Result := '';
  for Zone in FZones do
    if (SameText(AName, Zone) or AName.ToLower.EndsWith('.' + Zone)) and (Length(Zone) > Length(Result)) then
      Result := Zone;
  if Result = '' then
    raise EDnsHost.CreateFmt('The access key does not lead to the DNS records of %s at %s', [AName, FCompany]);
end;

function TDnsHost.IsIt(ARecord: TDNSRecord; const AName, AZone: string; AKind: TDNSRecordType): Boolean;
begin
  if FWhole then
    Result := SameText(ARecord.Name, AName)
  else
    Result := SameText(ARecord.Name.Replace('@', ''), AName.Substring(0, Length(AName) - Length(AZone)).TrimRight(['.']));
  Result := Result and (ARecord.RecordType = AKind);
end;

function TDnsHost.Put(const AName: string; AKind: TDNSRecordType; const AValue: string; ATtl, APriority: Integer): TMade;
var
  One, Made: TDNSRecord;
begin
  Result.Zone := ZoneOf(AName);
  One := TDNSRecord.Create;
  try
    One.Name := AName;
    if not FWhole then
      One.Name := AName.Substring(0, Length(AName) - Length(Result.Zone)).TrimRight(['.']);
    if One.Name = '' then
      One.Name := FTop;
    One.RecordType := AKind;
    One.Value := AValue;
    One.TTL := ATtl;
    One.Priority := APriority;
    try
      Made := FProvider.CreateRecord(Result.Zone, One);
    except
      on E: Exception do
        raise Failure(E);
    end;
    if Made = nil then
      raise EDnsHost.CreateFmt('%s did not say that it made the record', [FCompany]);
    Result.Id := Made.Id;
    Made.Free;
  finally
    One.Free;
  end;
end;

procedure TDnsHost.PutText(const AName, AText: string);
begin
  FMade.Add(Put(AName, drtTXT, '"' + AText + '"', 120));        // Vultr wants the quotes
end;

function TDnsHost.Values(const AName: string; AKind: TDNSRecordType): TArray<string>;
var
  Found: TArray<string>;
begin
  Insist(
    procedure
    begin
      Found := ReadValues(AName, AKind);
    end);
  Result := Found;
end;

function TDnsHost.ReadValues(const AName: string; AKind: TDNSRecordType): TArray<string>;
var
  Zone: string;
  List: TObjectList<TDNSRecord>;
  One: TDNSRecord;
begin
  Result := nil;
  Zone := ZoneOf(AName);
  try
    List := FProvider.ListRecords(Zone, AKind);
  except
    on E: Exception do
      raise Failure(E);
  end;
  try
    for One in List do
      if IsIt(One, AName, Zone, AKind) then
      begin
        if One.Tag = Proxied then
          raise EDnsHost.CreateFmt('%s goes through %s''s own web servers there ("Proxied"), and mail cannot. Set it to "DNS only" at %s', [AName, FCompany, FCompany]);
        Result := Result + [One.Value];
      end;
  finally
    List.Free;
  end;
end;

// However they are written.
function SameAddress(const AOne, AOther: string): Boolean;
var
  One, Other: TIOAddress;
begin
  Result := IOAddressFromString(AOne, 0, One) and IOAddressFromString(AOther, 0, Other) and
    (IOAddressToString(One) = IOAddressToString(Other));
end;

function TDnsHost.PutAddress(const AName, AAddress: string): Boolean;
var
  One: string;
  Kind: TDNSRecordType;
begin
  Kind := drtA;
  if AAddress.Contains(':') then
    Kind := drtAAAA;
  for One in Values(AName, Kind) do
    if (One = AAddress) or (Kind = drtAAAA) and SameAddress(One, AAddress) then
      Exit(False)
    else
      raise EDnsHost.CreateFmt('%s leads to %s already. Remove that record first, or take another name', [AName, One]);
  Put(AName, Kind, AAddress, 3600);
  Result := True;
end;

function TDnsHost.PutRecord(const AKind, AName, AValue, AOurs: string): Boolean;
var
  New: Boolean;
begin
  Insist(
    procedure
    begin
      New := PutOnce(AKind, AName, AValue, AOurs);     // it looks first, so none is made twice
    end);
  Result := New;
end;

// False when there is none that is ours.
function TDnsHost.Change(const AName, AOurs, AValue: string): Boolean;
var
  Zone: string;
  List: TObjectList<TDNSRecord>;
  One: TDNSRecord;
begin
  Result := False;
  Zone := ZoneOf(AName);
  List := nil;
  try
    try
      List := FProvider.ListRecords(Zone, drtTXT);
      for One in List do
        if IsIt(One, AName, Zone, drtTXT) and One.Value.Replace('"', '').StartsWith(AOurs) then
        begin
          One.Value := '"' + AValue + '"';
          FProvider.UpdateRecord(Zone, One);
          Exit(True);
        end;
    except
      on E: Exception do
        raise Failure(E);
    end;
  finally
    List.Free;
  end;
end;

// It understood, and does not want the record like that.
function NotTaken(E: Exception): Boolean;
begin
  Result := E.Message.Contains('HTTP 400') or E.Message.Contains('HTTP 422');
end;

function TDnsHost.PutOnce(const AKind, AName, AValue, AOurs: string): Boolean;
var
  One, Text, Start: string;
  Parts: TArray<string>;
begin
  // Beside a CNAME there may be nothing else, and what it leads to counts instead.
  for One in ReadValues(AName, drtCNAME) do
    raise EDnsHost.CreateFmt('%s is another name for %s at %s', [AName, One, FCompany]);
  if MatchStr(AKind, ['A', 'AAAA']) then
    Exit(PutAddress(AName, AValue));
  if AKind = 'MX' then
  begin
    Parts := AValue.Split([' ']);
    for One in ReadValues(AName, drtMX) do
      if SameText(One.TrimRight(['.']), Parts[1]) then
        Exit(False);
    for One in ReadValues(AName, drtMX) do
      if not MatchText(One.TrimRight(['.']), AOurs.Split([' '])) then
        raise EDnsHost.CreateFmt('The mail of %s goes to %s already', [AName, One]);
    Put(AName, drtMX, Parts[1], 3600, StrToInt(Parts[0]));
    Exit(True);
  end;
  if AKind = 'CAA' then
  begin
    for One in ReadValues(AName, drtCAA) do
      if SameText(One.Replace(' ', ''), AValue.Replace(' ', '')) then
        Exit(False)
      else
        raise EDnsHost.CreateFmt('%s says already who may make certificates for it: %s', [AName, One]);
    try
      Put(AName, drtCAA, AValue, 3600);
    except
      // Some look at what is in the quotes, and want a domain there. It may be only the blanks that it does not like.
      on E: EDnsHost do
      begin
        if (E is EDnsHostAway) or not NotTaken(E) or not AValue.Contains(';') then
          raise;
        try
          Put(AName, drtCAA, AValue.Replace('; ', ';'), 3600);
        except
          on E2: EDnsHost do
          begin
            if (E2 is EDnsHostAway) or not NotTaken(E2) then
              raise;
            raise EDnsHostPlain.CreateFmt('%s does not take this record, only a simpler one. Press "Check its DNS records" again: it shows that one', [FCompany]);
          end;
        end;
      end;
    end;
    Exit(True);
  end;
  if AKind <> 'TXT' then
    raise EDnsHost.CreateFmt('A record of the kind %s is not set here', [AKind]);
  Start := (AValue + ';').Split([' ', ';'])[0].ToLower;
  for One in ReadValues(AName, drtTXT) do
  begin
    Text := One.Replace('" "', '').Replace('"', '');    // a long one is in pieces
    if Text = AValue then
      Exit(False);
    if (AOurs <> '') and Text.StartsWith(AOurs) then
      Exit(Change(AName, AOurs, AValue));
    if Text.ToLower.StartsWith(Start) then
      raise EDnsHost.CreateFmt('%s has another one already: %s', [AName, Text]);
  end;
  Put(AName, drtTXT, '"' + AValue + '"', 3600);
  Result := True;
end;

function TDnsHost.Clear: Boolean;
var
  One: TMade;
begin
  Result := True;
  for One in FMade do
    try
      FProvider.DeleteRecord(One.Zone, One.Id);
    except
      Result := False;          // it does no harm there
    end;
  FMade.Clear;
end;

end.
