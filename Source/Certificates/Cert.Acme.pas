unit Cert.Acme;

// A CERTIFICATE FROM LET'S ENCRYPT, or another authority that speaks ACME (RFC 8555), proved
// by a DNS record (the dns-01 challenge), so that nothing has to be reachable from outside.
//
// TAcme.Obtain blocks for as long as it takes, minutes sometimes: it is for a thread of its
// own. Stop, from any thread, ends it. Who sets the records is the caller's part.
//
// The chain that comes is checked: it must be for the key and all the names asked for, and
// valid now. CertPfx puts it and the key in the PKCS#12 form libio reads.

interface

uses
  System.SysUtils, System.Classes, System.SyncObjs, System.JSON,
  LibIO.HTTP, LibIO.HTTP.Sync, Crypto.Pkcs1;

const
  LetsEncrypt = 'https://acme-v02.api.letsencrypt.org/directory';
  // For trying things out: its certificates are trusted by nobody, and it is patient.
  LetsEncryptStaging = 'https://acme-staging-v02.api.letsencrypt.org/directory';

type
  EAcme = class(Exception);

  TAcmeRecord = record
    Name, Value: string;        // a TXT record
  end;

  // Sets the records and returns when the world can see them, or raises.
  TAcmePublish = reference to procedure(const ARecords: TArray<TAcmeRecord>);
  TAcmeSay = reference to procedure(const AText: string);

  TAcme = class
  strict private
    FDirectory: string;
    FKey: TRsaKey;
    FSay: TAcmeSay;
    FHttp: TIOHTTPSyncClient;
    FStop: TEvent;
    FNonce, FAccount: string;
    FUrls: TJSONObject;
    function Send(const AMethod, AUrl, ABody: string; out AHead: TStringList): string;
    // APayload '' for POST-as-GET (6.3).
    function Post(const AUrl, APayload: string; out AHead: TStringList): string;
    function PostJson(const AUrl, APayload: string): TJSONObject; overload;
    function PostJson(const AUrl, APayload: string; out ALocation: string; out AWaitMs: Integer): TJSONObject; overload;
    function Jwk: string;
    function Address(const AName: string): string;
    // Until its status is none of those: AWhile is '|pending|processing|'.
    function Wait(const AUrl, AWhile: string): TJSONObject;
  public
    // AKey: the account's. The account is made when there is none, which agrees to the
    // authority's terms: ask the person first.
    constructor Create(const ADirectory: string; const AKey: TRsaKey; const ASay: TAcmeSay = nil);
    destructor Destroy; override;
    // The certificates, DER, the one for ANames first.
    function Obtain(const ANames: TArray<string>; const ACertKey: TRsaKey; const APublish: TAcmePublish): TArray<TBytes>;
    // Makes the account when there is none. Obtain does it too.
    procedure SignOn;
    // Its address, and the name by which a CAA record says that this authority may ('' when it does not tell).
    function Issuer: string;
    property Account: string read FAccount;
    procedure Stop;
    // Raises when Stop was called; else True after that long.
    procedure Pause(AMs: Integer);
  end;

function CertNewRsaKey: TRsaKey;
function CertRsaPem(const AKey: TRsaKey): string;
function CertRsaFromPem(const AText: string): TRsaKey;
// What asks for the certificate, signed with its key (RFC 2986).
function CertificateRequest(const ANames: TArray<string>; const AKey: TRsaKey): TBytes;
// With no password, so the file is as secret as the key. The key's own certificate first.
function CertPfx(const AKey: TRsaKey; const AChain: TArray<TBytes>): TBytes;

implementation

uses
  System.DateUtils, System.Math, System.StrUtils, LibIO.Core,
  Crypto.Asn1, Crypto.Base64Url, Crypto.BigInt, Crypto.Hash, Crypto.Hmac, Crypto.Pem, Crypto.Pkcs12, Crypto.Random, Crypto.RSA,
  Crypto.X509;

const
  MostWaitMs = 10 * 60 * 1000;  // for the authority to look
  RsaEncryption = '1.2.840.113549.1.1.1';
  Sha256WithRsa = '1.2.840.113549.1.1.11';

{ --- keys and the forms they travel in ------------------------------------------------- }

function PrivateDer(const AKey: TRsaKey): TBytes;

  function Num(const AValue: TBigInt): TBytes;
  begin
    Result := DerUInt(BigToBytes(AValue));
  end;

begin
  Result := DerSeq([DerInt(0), Num(AKey.N), Num(AKey.E), Num(AKey.D), Num(AKey.P), Num(AKey.Q), Num(AKey.DP), Num(AKey.DQ),
    Num(AKey.QInv)]);
end;

function PublicDer(const AKey: TRsaKey): TBytes;
begin
  Result := DerSeq([DerAlg(RsaEncryption, DerNull), DerTlv(asnBitString, DerCat([TBytes.Create(0),
    DerSeq([DerUInt(BigToBytes(AKey.N)), DerUInt(BigToBytes(AKey.E))])]))]);
end;

function CertNewRsaKey: TRsaKey;
var
  Made: TRsaPrivateKey;

  function Num(const AValue: TBigNum): TBytes;
  begin
    Result := DerUInt(TBig.ToBytes(AValue));
  end;

begin
  Made := TRsa.Generate(2048);
  Result := RsaPrivateKeyFromDer(DerSeq([DerInt(0), Num(Made.N), Num(Made.E), Num(Made.D), Num(Made.P), Num(Made.Q),
    Num(Made.DP), Num(Made.DQ), Num(Made.QInv)]));
end;

function CertRsaPem(const AKey: TRsaKey): string;
begin
  Result := PemEncode('RSA PRIVATE KEY', PrivateDer(AKey));
end;

function CertRsaFromPem(const AText: string): TRsaKey;
begin
  Result := RsaPrivateKeyFromDer(PemDecode(AText, 'RSA PRIVATE KEY'));
end;

function Signed(const AKey: TRsaKey; const AData: TBytes): TBytes;
begin
  Result := RsaSign(AKey, hkSHA256, HashOf(hkSHA256, AData));
end;

function CertificateRequest(const ANames: TArray<string>; const AKey: TRsaKey): TBytes;
var
  Name: string;
  Names, Extensions, Info: TBytes;
begin
  Names := nil;
  for Name in ANames do
    Names := Names + DerTlv($82, TEncoding.ASCII.GetBytes(Name));       // dNSName
  Extensions := DerSeq([DerSeq([DerOid('2.5.29.17'), DerOctets(DerTlv(asnSequence, Names))])]);
  Info := DerSeq([DerInt(0), DerSeq([]), PublicDer(AKey),
    DerTlv($A0, DerSeq([DerOid('1.2.840.113549.1.9.14'), DerTlv(asnSet, Extensions)]))]);
  Result := DerSeq([Info, DerAlg(Sha256WithRsa, DerNull), DerTlv(asnBitString, DerCat([TBytes.Create(0), Signed(AKey, Info)]))]);
end;

function CertPfx(const AKey: TRsaKey; const AChain: TArray<TBytes>): TBytes;
const
  Data = '1.2.840.113549.1.7.1';
  Rounds = 2048;
var
  Bags, Safe, Salt, Mac, Id: TBytes;
  I: Integer;

  function Bag(const AKind: string; const AContent: TBytes; AOurs: Boolean): TBytes;
  begin
    Result := DerCat([DerOid('1.2.840.113549.1.12.10.1.' + AKind), DerTlv($A0, AContent)]);
    if AOurs then
      Result := Result + DerTlv(asnSet, DerSeq([DerOid('1.2.840.113549.1.9.21'), DerTlv(asnSet, DerOctets(Id))]));
    Result := DerTlv(asnSequence, Result);
  end;

begin
  Id := Copy(HashOf(hkSHA256, AChain[0]), 0, 20);
  Bags := Bag('1', DerSeq([DerInt(0), DerAlg(RsaEncryption, DerNull), DerOctets(PrivateDer(AKey))]), True);
  for I := 0 to High(AChain) do
    Bags := Bags + Bag('3', DerSeq([DerOid('1.2.840.113549.1.9.22.1'), DerTlv($A0, DerOctets(AChain[I]))]), I = 0);
  Safe := DerSeq([DerSeq([DerOid(Data), DerTlv($A0, DerOctets(DerTlv(asnSequence, Bags)))])]);
  Salt := SecureRandomBytes(16);
  Mac := Hmac(hkSHA256, Pkcs12Kdf(hkSHA256, Pkcs12PasswordBytes(''), Salt, 3, Rounds, 32), Safe);
  Result := DerSeq([DerInt(3), DerSeq([DerOid(Data), DerTlv($A0, DerOctets(Safe))]),
    DerSeq([DerSeq([DerAlg('2.16.840.1.101.3.4.2.1', DerNull), DerOctets(Mac)]), DerOctets(Salt), DerInt(Rounds)])]);
end;

{ --- the exchange ------------------------------------------------------------------------ }

function Quoted(const AText: string): string;
var
  Value: TJSONString;
begin
  Value := TJSONString.Create(AText);
  try
    Result := Value.ToJSON;
  finally
    Value.Free;
  end;
end;

function InBase64Url(const AText: string): string;
begin
  Result := Base64UrlEncode(TEncoding.UTF8.GetBytes(AText));
end;

function ObjectOf(const AText: string): TJSONObject;
var
  Value: TJSONValue;
begin
  Value := TJSONObject.ParseJSONValue(AText);
  if not (Value is TJSONObject) then
  begin
    Value.Free;
    raise EAcme.Create('The certificate authority sent something that cannot be read');
  end;
  Result := TJSONObject(Value);
end;

function TextIn(AObject: TJSONObject; const AName: string): string;
begin
  if (AObject = nil) or not AObject.TryGetValue<string>(AName, Result) then
    Result := '';
end;

// A problem document (RFC 7807), with what is inside it (RFC 8555 6.7.1).
function Problem(AObject: TJSONObject): string;
var
  Inner: TJSONArray;
  One: TJSONValue;
begin
  Result := TextIn(AObject, 'detail');
  if Result = '' then
    Result := TextIn(AObject, 'type');
  if (AObject <> nil) and AObject.TryGetValue<TJSONArray>('subproblems', Inner) then
    for One in Inner do
      if One is TJSONObject then
        Result := Result + '; ' + TextIn(TJSONObject(One), 'detail');
end;

constructor TAcme.Create(const ADirectory: string; const AKey: TRsaKey; const ASay: TAcmeSay);
begin
  inherited Create;
  FDirectory := ADirectory;
  FKey := AKey;
  FSay := ASay;
  FStop := TEvent.Create(nil, True, False, '');
  FHttp := TIOHTTPSyncClient.Create;
end;

destructor TAcme.Destroy;
begin
  FUrls.Free;
  FHttp.Free;
  FStop.Free;
  inherited;
end;

procedure TAcme.Stop;
begin
  FStop.SetEvent;
  FHttp.Cancel;
end;

procedure TAcme.Pause(AMs: Integer);
begin
  if FStop.WaitFor(AMs) = wrSignaled then
    raise EAcme.Create('It was stopped');
end;

function TAcme.Send(const AMethod, AUrl, ABody: string; out AHead: TStringList): string;
var
  Request: TIOHTTPClientRequest;
  Response: TIOHTTPResponse;
  Status: TIOStatus;
  Answer: TJSONObject;
  Why: string;
begin
  Pause(0);
  AHead := nil;
  Response := nil;
  Request := TIOHTTPClientRequest.Create(AUrl, AMethod);
  try
    Request.TimeoutMs := 30000;
    Request.MaxRedirects := 0;
    Request.AddHeader('User-Agent', 'delphi-acme/1');
    if ABody <> '' then
    begin
      Request.AddHeader('Content-Type', 'application/jose+json');
      Request.SetBodyText(ABody);
    end;
    Status := FHttp.Execute(Request, Response);
    Pause(0);
    if Status <> IO_OK then
      raise EAcme.CreateFmt('The certificate authority cannot be reached (%d)', [Status]);
    if Response.HeaderValue('replay-nonce') <> '' then
      FNonce := Response.HeaderValue('replay-nonce');
    Result := TEncoding.UTF8.GetString(Response.Body);
    if Response.StatusCode >= 400 then
    begin
      Why := '';
      if Response.HeaderValue('content-type').Contains('json') then
      begin
        Answer := ObjectOf(Result);
        try
          if TextIn(Answer, 'type').EndsWith(':badNonce') then
            raise EAcme.Create('badNonce');
          Why := Problem(Answer);
        finally
          Answer.Free;
        end;
      end;
      raise EAcme.CreateFmt('The certificate authority says no (%d): %s', [Response.StatusCode, Why]);
    end;
    AHead := TStringList.Create;
    AHead.Assign(Response.Headers);
  finally
    Response.Free;
    Request.Free;
  end;
end;

function TAcme.Address(const AName: string): string;
var
  Head: TStringList;
begin
  if FUrls = nil then
  begin
    FUrls := ObjectOf(Send('GET', FDirectory, '', Head));
    Head.Free;
  end;
  Result := TextIn(FUrls, AName);
  if Result = '' then
    raise EAcme.CreateFmt('The certificate authority does not offer %s', [AName]);
end;

// In the order RFC 7638 wants for the thumbprint.
function TAcme.Jwk: string;
begin
  Result := Format('{"e":"%s","kty":"RSA","n":"%s"}', [Base64UrlEncode(BigToBytes(FKey.E)), Base64UrlEncode(BigToBytes(FKey.N))]);
end;

function TAcme.Post(const AUrl, APayload: string; out AHead: TStringList): string;
var
  Protected_, Payload, Who: string;
  Tries: Integer;
begin
  for Tries := 1 to 5 do
  begin
    if FNonce = '' then
    begin
      Send('HEAD', Address('newNonce'), '', AHead);
      AHead.Free;
      if FNonce = '' then
        raise EAcme.Create('The certificate authority gave no nonce');
    end;
    if FAccount = '' then
      Who := '"jwk":' + Jwk
    else
      Who := '"kid":' + Quoted(FAccount);
    Protected_ := InBase64Url(Format('{"alg":"RS256",%s,"nonce":%s,"url":%s}', [Who, Quoted(FNonce), Quoted(AUrl)]));
    Payload := InBase64Url(APayload);
    FNonce := '';               // each is good for once
    try
      Exit(Send('POST', AUrl, Format('{"protected":"%s","payload":"%s","signature":"%s"}', [Protected_, Payload,
        Base64UrlEncode(Signed(FKey, TEncoding.ASCII.GetBytes(Protected_ + '.' + Payload)))]), AHead));
    except
      on E: EAcme do
        if (E.Message <> 'badNonce') or (Tries = 5) then
          raise;
    end;
  end;
end;

function TAcme.PostJson(const AUrl, APayload: string; out ALocation: string; out AWaitMs: Integer): TJSONObject;
var
  Head: TStringList;
  Text: string;
begin
  Text := Post(AUrl, APayload, Head);
  try
    ALocation := Head.Values['location'];
    AWaitMs := EnsureRange(StrToIntDef(Head.Values['retry-after'], 3), 1, 60) * 1000;
  finally
    Head.Free;
  end;
  Result := ObjectOf(Text);
end;

function TAcme.PostJson(const AUrl, APayload: string): TJSONObject;
var
  Location: string;
  WaitMs: Integer;
begin
  Result := PostJson(AUrl, APayload, Location, WaitMs);
end;

function TAcme.Wait(const AUrl, AWhile: string): TJSONObject;
var
  Location: string;
  WaitMs: Integer;
  Until_: UInt64;
begin
  Until_ := IONowMs + MostWaitMs;
  repeat
    Result := PostJson(AUrl, '', Location, WaitMs);
    if not AWhile.Contains('|' + TextIn(Result, 'status') + '|') then
      Exit;
    FreeAndNil(Result);
    Pause(WaitMs);
  until IONowMs > Until_;
  raise EAcme.Create('The certificate authority takes too long');
end;

procedure TAcme.SignOn;
var
  WaitMs: Integer;
begin
  if FAccount = '' then
    PostJson(Address('newAccount'), '{"termsOfServiceAgreed":true}', FAccount, WaitMs).Free;
  if FAccount = '' then
    raise EAcme.Create('The certificate authority gave no account');
end;

function TAcme.Issuer: string;
var
  List: TJSONArray;
begin
  Result := '';
  Address('newOrder');          // has it read what it offers
  if FUrls.TryGetValue<TJSONArray>('meta.caaIdentities', List) and (List.Count > 0) then
    Result := List.Items[0].Value;
end;

function TAcme.Obtain(const ANames: TArray<string>; const ACertKey: TRsaKey; const APublish: TAcmePublish): TArray<TBytes>;
type
  TOpen = record
    Name, Authorization, Challenge: string;
  end;
var
  Order, Item, Challenge, Error: TJSONObject;
  Part, Found: TJSONValue;
  List: TJSONArray;
  Open: TArray<TOpen>;
  One: TOpen;
  Records: TArray<TAcmeRecord>;
  Mine: TAcmeRecord;
  OrderUrl, Finalize, Name, Names, Thumb, Status, Why: string;
  WaitMs: Integer;
  Info: TX509Info;
  Head: TStringList;

  procedure Say(const AText: string);
  begin
    if Assigned(FSay) then
      FSay(AText);
  end;

begin
  Say('Asking the certificate authority');
  SignOn;
  Names := '';
  for Name in ANames do
    Names := Names + IfThen(Names <> '', ',') + '{"type":"dns","value":' + Quoted(Name) + '}';
  Order := PostJson(Address('newOrder'), '{"identifiers":[' + Names + ']}', OrderUrl, WaitMs);
  try
    Finalize := TextIn(Order, 'finalize');
    if not Order.TryGetValue<TJSONArray>('authorizations', List) then
      raise EAcme.Create('The certificate authority''s order has nothing to prove');
    Thumb := Base64UrlEncode(HashOf(hkSHA256, TEncoding.ASCII.GetBytes(Jwk)));
    Open := nil;
    Records := nil;
    for Part in List do
    begin
      Item := PostJson(Part.Value, '');
      try
        Status := TextIn(Item, 'status');
        if Status = 'valid' then
          Continue;             // proved not long ago
        if Status <> 'pending' then
          raise EAcme.Create('The certificate authority will not look at ' + Part.Value);
        One := Default(TOpen);
        One.Name := TextIn(Item.GetValue('identifier') as TJSONObject, 'value');
        One.Authorization := Part.Value;
        for Found in Item.GetValue('challenges') as TJSONArray do
        begin
          Challenge := Found as TJSONObject;
          if TextIn(Challenge, 'type') = 'dns-01' then
          begin
            One.Challenge := TextIn(Challenge, 'url');
            Mine.Name := '_acme-challenge.' + One.Name;
            Mine.Value := Base64UrlEncode(HashOf(hkSHA256, TEncoding.ASCII.GetBytes(TextIn(Challenge, 'token') + '.' + Thumb)));
          end;
        end;
        if One.Challenge = '' then
          raise EAcme.CreateFmt('%s cannot be proved by DNS', [One.Name]);
        Open := Open + [One];
        Records := Records + [Mine];
      finally
        Item.Free;
      end;
    end;
  finally
    Order.Free;
  end;
  if Records <> nil then
    APublish(Records);
  Say('The certificate authority looks at the DNS records');
  for One in Open do
    PostJson(One.Challenge, '{}').Free;
  for One in Open do
  begin
    Item := Wait(One.Authorization, '|pending|');
    try
      if TextIn(Item, 'status') = 'valid' then
        Continue;
      Why := '';
      for Found in Item.GetValue('challenges') as TJSONArray do
        if (Found as TJSONObject).TryGetValue<TJSONObject>('error', Error) then
          Why := Problem(Error);
      raise EAcme.CreateFmt('The certificate authority did not accept %s: %s', [One.Name, Why]);
    finally
      Item.Free;
    end;
  end;
  Say('The certificate is being made');
  PostJson(Finalize, '{"csr":"' + Base64UrlEncode(CertificateRequest(ANames, ACertKey)) + '"}').Free;
  Order := Wait(OrderUrl, '|pending|ready|processing|');
  try
    if TextIn(Order, 'status') <> 'valid' then
    begin
      if not Order.TryGetValue<TJSONObject>('error', Error) then
        Error := nil;
      raise EAcme.Create('The certificate authority made no certificate: ' + Problem(Error));
    end;
    Result := PemDecodeAll(Post(TextIn(Order, 'certificate'), '', Head), 'CERTIFICATE');
    Head.Free;
  finally
    Order.Free;
  end;
  if Result = nil then
    raise EAcme.Create('The certificate authority sent no certificate');
  Info := ParseX509(Result[0]);
  if Base64UrlEncode(Info.Spki) <> Base64UrlEncode(PublicDer(ACertKey)) then
    raise EAcme.Create('The certificate that came is for another key');
  for Name in ANames do
    if not MatchText(Name, Info.DnsNames) then
      raise EAcme.CreateFmt('The certificate that came is not for %s', [Name]);
  if (Info.NotAfter < TDateTime.NowUTC) or (Info.NotBefore > IncHour(TDateTime.NowUTC, 1)) then
    raise EAcme.Create('The certificate that came is not valid now; is this machine''s clock right?');
end;

end.
