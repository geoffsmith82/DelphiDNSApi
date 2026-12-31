unit Cert.DnsLookup;

// ASKS A NAME SERVER ITSELF, over libio: UDP, and TCP when the answer did not fit. For what
// the system's resolver has no call for (NS, TXT), and to ask one server in particular.
//
// An answer counts only from the server that was asked, to the port and with the
// number the question had - both random - and for the same question.
//
// Everything on the loop's thread. Nothing is remembered; the name server does that.

interface

uses
  System.SysUtils, LibIO.Core, LibIO.Sockets;

type
  TDnsKind = (A = 1, NS = 2, CNAME = 5, PTR = 12, MX = 15, TXT = 16, AAAA = 28, CAA = 257);

  TDnsRecord = record
    Kind: Integer;
    Name: string;
    Text: string;               // an address, a host or a TXT's text
    Preference: Integer;
  end;

  TDnsAnswer = record
    Failure: string;            // '' when a server answered
    Code: Integer;              // RCODE: 0 there is such a name, 3 there is not
    Truncated: Boolean;
    Records: TArray<TDnsRecord>;
  end;

  TDnsAnswered = reference to procedure(const AAnswer: TDnsAnswer);

  TDnsLookup = class
  strict private
    FLoop: TIOLoop;
    FServers: TArray<TIOAddress>;
    FTryMs: Integer;
  public
    // '192.0.2.53' or '192.0.2.53:5353'. None: the system's.
    constructor Create(ALoop: TIOLoop; const AServers: TArray<string> = nil; ATryMs: Integer = 3000);
    class function SystemServers: TArray<string>; static;
    // ADone is called once, never from inside this.
    procedure Ask(const AName: string; AKind: TDnsKind; const ADone: TDnsAnswered);
  end;

// The texts of the records of that kind.
function DnsTexts(const AAnswer: TDnsAnswer; AKind: TDnsKind): TArray<string>;

// With no network in them, for tests. DnsRead is False for bytes that are not an
// answer to that question.
function DnsQuestion(AId: Word; const AName: string; AKind: TDnsKind): TBytes;
function DnsRead(const AData: TBytes; ACount: Integer; AId: Word; const AName: string; AKind: TDnsKind;
  out AAnswer: TDnsAnswer): Boolean;

implementation

uses
{$IFDEF MSWINDOWS}
  Winapi.Windows, Winapi.IpHlpApi, Winapi.IpTypes,
{$ENDIF}
  System.IOUtils, Crypto.Random;

{ --- the format (RFC 1035 4) -------------------------------------------------------- }

function DnsQuestion(AId: Word; const AName: string; AKind: TDnsKind): TBytes;
var
  Part: string;
begin
  // Recursion wanted; one question; one more record, which says 1232 bytes fit (RFC 6891).
  Result := TBytes.Create(Hi(AId), Lo(AId), 1, 0, 0, 1, 0, 0, 0, 0, 0, 1);
  for Part in AName.TrimRight(['.']).Split(['.']) do
  begin
    if (Part = '') or (Length(Part) > 63) then
      raise EArgumentException.Create(AName + ' is not a name');
    Result := Result + [Byte(Length(Part))] + TEncoding.ASCII.GetBytes(Part);
  end;
  Result := Result + TBytes.Create(0, Ord(AKind) shr 8, Ord(AKind) and $FF, 0, 1, 0, 0, 41, 1232 shr 8, 1232 and $FF, 0, 0, 0, 0, 0, 0);
end;

function DnsRead(const AData: TBytes; ACount: Integer; AId: Word; const AName: string; AKind: TDnsKind;
  out AAnswer: TDnsAnswer): Boolean;
var
  At: Integer;

  function Num(AAt: Integer): Integer;
  begin
    if AAt + 2 > ACount then
      raise EConvertError.Create('short');
    Result := AData[AAt] shl 8 or AData[AAt + 1];
  end;

  // ANext: after the name where it stands, not where it points to.
  function Name(AAt: Integer; out ANext: Integer): string;
  var
    Size, Jumps, I: Integer;
  begin
    Result := '';
    ANext := -1;
    Jumps := 0;
    while True do
    begin
      if AAt >= ACount then
        raise EConvertError.Create('short');
      Size := AData[AAt];
      if Size = 0 then
        Break;
      if Size >= $C0 then
      begin
        if ANext < 0 then
          ANext := AAt + 2;
        Inc(Jumps);
        if Jumps > 30 then
          raise EConvertError.Create('round in circles');
        AAt := Num(AAt) and $3FFF;
      end
      else
      begin
        if (Size > 63) or (AAt + 1 + Size > ACount) or (Length(Result) > 255) then
          raise EConvertError.Create('not a name');
        if Result <> '' then
          Result := Result + '.';
        for I := AAt + 1 to AAt + Size do
          if AData[I] in [33 .. 126] then
            Result := Result + Char(AData[I])
          else
            Result := Result + '?';
        Inc(AAt, Size + 1);
      end;
    end;
    if ANext < 0 then
      ANext := AAt + 1;
  end;

  function Text(AFrom, ANext: Integer): string;
  var
    Size: Integer;
  begin
    Result := '';
    while AFrom < ANext do
    begin
      Size := AData[AFrom];
      if AFrom + 1 + Size > ANext then
        raise EConvertError.Create('short');
      Result := Result + TEncoding.ANSI.GetString(AData, AFrom + 1, Size);
      Inc(AFrom, Size + 1);
    end;
  end;

var
  I, J, Next, Size, Skip: Integer;
  One: TDnsRecord;
begin
  AAnswer := Default(TDnsAnswer);
  try
    if (ACount < 12) or (Num(0) <> AId) or (AData[2] and $80 = 0) or (Num(4) <> 1) then
      Exit(False);
    if not SameText(Name(12, At), AName.TrimRight(['.'])) or (Num(At) <> Ord(AKind)) or (Num(At + 2) <> 1) then
      Exit(False);
    Inc(At, 4);
    AAnswer.Code := AData[3] and 15;
    AAnswer.Truncated := AData[2] and 2 <> 0;
    if AAnswer.Truncated then
      Exit(True);
    for I := 1 to Num(6) do
    begin
      One := Default(TDnsRecord);
      One.Name := Name(At, Next);
      One.Kind := Num(Next);
      Size := Num(Next + 8);
      At := Next + 10;
      if At + Size > ACount then
        Exit(False);
      case One.Kind of
        Ord(TDnsKind.A):
          if Size = 4 then
            One.Text := Format('%d.%d.%d.%d', [AData[At], AData[At + 1], AData[At + 2], AData[At + 3]]);
        Ord(TDnsKind.AAAA):
          if Size = 16 then
            for J := 0 to 7 do
              One.Text := (One.Text + ':' + IntToHex(Num(At + 2 * J), 1).ToLower).TrimLeft([':']);
        Ord(TDnsKind.NS), Ord(TDnsKind.CNAME), Ord(TDnsKind.PTR):
          One.Text := Name(At, Skip);
        Ord(TDnsKind.MX):
          begin
            One.Preference := Num(At);
            One.Text := Name(At + 2, Skip);
          end;
        Ord(TDnsKind.TXT):
          One.Text := Text(At, At + Size);
        // '0 issue "letsencrypt.org"': its flags, the length of its tag, the tag and the rest (RFC 8659)
        Ord(TDnsKind.CAA):
          if (Size > 2) and (AData[At + 1] < Size - 1) then
            One.Text := Format('%d %s "%s"', [AData[At], TEncoding.ANSI.GetString(AData, At + 2, AData[At + 1]).ToLower,
              TEncoding.ANSI.GetString(AData, At + 2 + AData[At + 1], Size - 2 - AData[At + 1])]);
      end;
      AAnswer.Records := AAnswer.Records + [One];
      Inc(At, Size);
    end;
    Result := True;
  except
    on EConvertError do
      Result := False;
  end;
end;

{ --- one question ------------------------------------------------------------------- }

type
  // Held by libio's callbacks and its timer until it has answered.
  TDnsAsking = class(TInterfacedObject)
  strict private
    FLoop: TIOLoop;
    FServers: TArray<TIOAddress>;
    FTryMs, FTry: Integer;
    FName: string;
    FKind: TDnsKind;
    FDone: TDnsAnswered;
    FHold: IInterface;          // ourselves, until the end
    FId: Word;
    FAsk, FBuffer: TBytes;
    FHave: Integer;             // over TCP
    FSocket: TIODatagramSocket;
    FTcp: TIOConnection;
    FTimer: IIOCancellable;
    FTurn: Integer;             // callbacks of a try that is over have another
    FWhy: string;
    procedure Next;
    procedure Close;
    procedure Receive;
    procedure Finish(const AAnswer: TDnsAnswer);
    procedure OverTcp(const AServer: TIOAddress);
    procedure ReadTcp(ATurn: Integer);
    function Server: TIOAddress;
  public
    constructor Create(ALoop: TIOLoop; const AServers: TArray<TIOAddress>; ATryMs: Integer; const AName: string;
      AKind: TDnsKind; const ADone: TDnsAnswered);
  end;

constructor TDnsAsking.Create(ALoop: TIOLoop; const AServers: TArray<TIOAddress>; ATryMs: Integer; const AName: string;
  AKind: TDnsKind; const ADone: TDnsAnswered);
begin
  inherited Create;
  FLoop := ALoop;
  FServers := AServers;
  FTryMs := ATryMs;
  FName := AName;
  FKind := AKind;
  FDone := ADone;
  FHold := Self;
  FTry := -1;
  FWhy := 'no name server answered';
  FTimer := IOSetTimeout(FLoop, 0,
    procedure
    begin
      Next;
    end);
end;

function TDnsAsking.Server: TIOAddress;
begin
  Result := FServers[FTry mod Length(FServers)];
end;

procedure TDnsAsking.Close;
var
  Socket: TIODatagramSocket;
  Tcp: TIOConnection;
begin
  Inc(FTurn);
  if FTimer <> nil then
    FTimer.Cancel;
  FTimer := nil;
  Socket := FSocket;
  Tcp := FTcp;
  FSocket := nil;
  FTcp := nil;
  if (Socket <> nil) or (Tcp <> nil) then
    IOSetTimeout(FLoop, 0,      // not inside its own callback
      procedure
      begin
        Socket.Free;
        Tcp.Free;
      end);
end;

procedure TDnsAsking.Finish(const AAnswer: TDnsAnswer);
var
  Done: TDnsAnswered;
  Hold: IInterface;
begin
  Close;
  Done := FDone;
  FDone := nil;
  Hold := FHold;                // the last thing that goes
  FHold := nil;
  if Assigned(Done) then
    Done(AAnswer);
end;

procedure TDnsAsking.Next;
var
  Hold: IInterface;
  Ask: TBytes;
  Turn: Integer;
  Answer: TDnsAnswer;
begin
  Close;
  Inc(FTry);
  // Each of them, and then each again.
  if (Length(FServers) = 0) or (FTry >= 2 * Length(FServers)) then
  begin
    Answer := Default(TDnsAnswer);
    Answer.Failure := FWhy;
    Finish(Answer);
    Exit;
  end;
  Hold := Self;
  Turn := FTurn;
  FTimer := IOSetTimeout(FLoop, FTryMs,
    procedure
    begin
      if (Hold <> nil) and (Turn = FTurn) then
        Next;
    end);
  try
    Ask := SecureRandomBytes(2);
    FId := Ask[0] shl 8 or Ask[1];
    FAsk := DnsQuestion(FId, FName, FKind);
    SetLength(FBuffer, 4096);
    FSocket := TIODatagramSocket.Create(FLoop, 0, Server.Family);
    Receive;
    Ask := FAsk;
    FSocket.PostSendTo(@Ask[0], Length(Ask), Server,
      procedure(Status: TIOStatus; Count: Cardinal)
      begin
        Ask := nil;             // what kept the bytes alive
      end);
  except
    on E: EArgumentException do
    begin
      Answer := Default(TDnsAnswer);
      Answer.Code := 3;         // there can be no such name
      Finish(Answer);
    end;
    on E: Exception do
      FWhy := E.Message;        // the timer goes on to the next
  end;
end;

procedure TDnsAsking.Receive;
var
  Hold: IInterface;
  Buffer: TBytes;
  Turn: Integer;
begin
  Hold := Self;
  Buffer := FBuffer;
  Turn := FTurn;
  FSocket.PostRecvFrom(@Buffer[0], Length(Buffer),
    procedure(Status: TIOStatus; Count: Cardinal; const From: TIOAddress)
    var
      Answer: TDnsAnswer;
      Asked: TIOAddress;
    begin
      if (Hold = nil) or (Turn <> FTurn) then
        Exit;
      Asked := Server;
      if (Status = IO_OK) and (IOAddressToString(From) = IOAddressToString(Asked)) and
        (IOAddressPort(From) = IOAddressPort(Asked)) and DnsRead(Buffer, Count, FId, FName, FKind, Answer) then
      begin
        if Answer.Truncated then
          OverTcp(Asked)
        else if Answer.Code in [0, 3] then
          Finish(Answer)
        else
        begin
          FWhy := Format('the name server failed, code %d', [Answer.Code]);
          Next;
        end;
      end
      else if Status = IO_OK then
        Receive;                // somebody else's; ours can still come
    end);
end;

procedure TDnsAsking.OverTcp(const AServer: TIOAddress);
var
  Hold: IInterface;
  Turn: Integer;
begin
  Close;
  Hold := Self;
  Turn := FTurn;
  FHave := 0;
  SetLength(FBuffer, 65537);
  FTimer := IOSetTimeout(FLoop, 2 * FTryMs,
    procedure
    begin
      if (Hold <> nil) and (Turn = FTurn) then
        Next;
    end);
  IOConnect(FLoop, IOAddressToString(AServer), IOAddressPort(AServer),
    procedure(Status: TIOStatus; Conn: TIOConnection)
    var
      Ask: TBytes;
    begin
      if (Hold = nil) or (Turn <> FTurn) or (Status <> IO_OK) then
      begin
        Conn.Free;
        Exit;
      end;
      FTcp := Conn;
      Ask := TBytes.Create(Hi(Word(Length(FAsk))), Lo(Word(Length(FAsk)))) + FAsk;
      FTcp.PostSendAll(@Ask[0], Length(Ask),
        procedure(Status: TIOStatus; Count: Cardinal)
        begin
          Ask := nil;
        end);
      ReadTcp(Turn);
    end);
end;

procedure TDnsAsking.ReadTcp(ATurn: Integer);
var
  Hold: IInterface;
  Buffer: TBytes;
  Turn: Integer;
begin
  Hold := Self;
  Turn := ATurn;
  Buffer := FBuffer;
  FTcp.PostRecv(@Buffer[FHave], Length(Buffer) - FHave,
    procedure(Status: TIOStatus; Count: Cardinal)
    var
      Answer: TDnsAnswer;
      Size: Integer;
    begin
      if (Hold = nil) or (Turn <> FTurn) then
        Exit;
      if (Status <> IO_OK) or (Count = 0) then
      begin
        Next;
        Exit;
      end;
      Inc(FHave, Count);
      Size := MaxInt - 2;
      if FHave >= 2 then
        Size := Buffer[0] shl 8 or Buffer[1];
      if FHave < Size + 2 then
        ReadTcp(Turn)
      else if DnsRead(Copy(Buffer, 2, Size), Size, FId, FName, FKind, Answer) and not Answer.Truncated and
        (Answer.Code in [0, 3]) then
        Finish(Answer)
      else
        Next;
    end);
end;

{ TDnsLookup }

constructor TDnsLookup.Create(ALoop: TIOLoop; const AServers: TArray<string>; ATryMs: Integer);
var
  Names: TArray<string>;
  Name, Host: string;
  Port: Integer;
  Address: TIOAddress;
begin
  inherited Create;
  FLoop := ALoop;
  FTryMs := ATryMs;
  Names := AServers;
  if Names = nil then
    Names := SystemServers;
  for Name in Names do
  begin
    Host := Name;
    Port := 53;
    if Name.CountChar(':') = 1 then
    begin
      Host := Name.Substring(0, Name.IndexOf(':'));
      Port := StrToInt(Name.Substring(Name.IndexOf(':') + 1));
    end;
    if IOAddressFromString(Host, Port, Address) then
      FServers := FServers + [Address];
  end;
  if FServers = nil then
    raise EArgumentException.Create('there is no name server to ask');
end;

class function TDnsLookup.SystemServers: TArray<string>;
{$IFDEF MSWINDOWS}
var
  Size: Cardinal;
  Info: TBytes;
  One: PIP_ADDR_STRING;
begin
  Result := nil;
  Size := 0;
  GetNetworkParams(nil, Size);
  SetLength(Info, Size);
  if (Size = 0) or (GetNetworkParams(PFixedInfo(Info), Size) <> ERROR_SUCCESS) then
    Exit;
  One := @PFixedInfo(Info).DnsServerList;
  while One <> nil do
  begin
    if AnsiChar(One.IpAddress.S[0]) <> #0 then
      Result := Result + [string(AnsiString(PAnsiChar(@One.IpAddress.S)))];
    One := One.Next;
  end;
end;
{$ELSE}
var
  Line: string;
  Parts: TArray<string>;
begin
  Result := nil;
  if FileExists('/etc/resolv.conf') then
    for Line in TFile.ReadAllLines('/etc/resolv.conf') do
    begin
      Parts := Line.Split([' ', #9], TStringSplitOptions.ExcludeEmpty);
      if (Length(Parts) >= 2) and (Parts[0] = 'nameserver') then
        Result := Result + [Parts[1]];
    end;
end;
{$ENDIF}

procedure TDnsLookup.Ask(const AName: string; AKind: TDnsKind; const ADone: TDnsAnswered);
begin
  TDnsAsking.Create(FLoop, FServers, FTryMs, AName, AKind, ADone);      // it holds itself
end;

function DnsTexts(const AAnswer: TDnsAnswer; AKind: TDnsKind): TArray<string>;
var
  One: TDnsRecord;
begin
  Result := nil;
  for One in AAnswer.Records do
    if One.Kind = Ord(AKind) then
      Result := Result + [One.Text];
end;

end.
