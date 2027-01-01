unit ApiKeyStore;

interface

uses
  System.SysUtils, System.Classes;

type
  EApiKeyStore = class(Exception);

  TApiKeyStore = class
  private
    class var FInstance: TApiKeyStore;
    class destructor Destroy;
  public
    constructor Create; virtual;

    // Saves an API key with a specified name
    procedure SaveApiKey(const Name, ApiKey: string); virtual; abstract;

    // Loads an API key by name
    function LoadApiKey(const Name: string): string; virtual; abstract;

    // Saves an Setting with a specified name
    procedure SaveSetting(const Name, Value: string); virtual; abstract;

    // Loads an Setting by name
    function LoadSetting(const Name: string): string; virtual; abstract;


    // Singleton instance access
    class function GetInstance: TApiKeyStore;
  end;

implementation

{$IFDEF MSWINDOWS}
uses
  ApiKeyStore.Windows; // Platform-specific unit for Windows
{$ENDIF}

constructor TApiKeyStore.Create;
begin
  inherited Create;
end;

class destructor TApiKeyStore.Destroy;
begin
  FreeAndNil(FInstance);
end;

class function TApiKeyStore.GetInstance: TApiKeyStore;
begin
  if not Assigned(FInstance) then
  begin
    {$IFDEF MSWINDOWS}
    FInstance := TWindowsApiKeyStore.Create;
    {$ELSE}
    raise EApiKeyStore.Create('There is no secure key store for this platform');
    {$ENDIF}
  end;
  Result := FInstance;
end;

end.

