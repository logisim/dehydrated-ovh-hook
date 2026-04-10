#!/usr/bin/php
<?php

define('OVH_API_EU', 'https://eu.api.ovh.com/1.0');
define('OVH_API_CA', 'https://ca.api.ovh.com/1.0');
define('DEFAULT_WAIT_DELAY', 60);

define('OVH_AK', 'b7f8f7d74f999cec');
define('OVH_AS', 'bbd118ce29562332dc5f9818e9ba1db4');

$configfile = getenv('CONFIG');
if (!file_exists($configfile)) {
  echo "Missing environment variable CONFIG\n";
  exit(1);
}

$ini = parse_ini_file($configfile);
if (!isset($ini['OVH_CK'])) {
  echo "Missing environment variable OVH_CK (OVH API consumer key)\n";
  exit(1);
}
$ovhck = $ini['OVH_CK'];
if (!isset($ini['DNS_WAIT_DELAY'])) {
  echo "Missing environment variable DNS_WAIT_DELAY (number of seconds to wait before DNS zone check, default is ".DEFAULT_WAIT_DELAY.")\n";
  $waitdelay = DEFAULT_WAIT_DELAY;
} else {
  $waitdelay = $ini['DNS_WAIT_DELAY'];
}

if ($argv[1] == 'deploy_challenge' || $argv[1] == 'clean_challenge') {
  $ovh = new OvhApi(OVH_API_EU, OVH_AK, OVH_AS, $ovhck);
  $zones = $ovh->get('/domain/zone');
  $domains = array(); // domain => [value => subdomain, ...]
  for ($i = 2; $i < count($argv); $i += 3) {
    $domain = $argv[$i];
    $subdomain = '';
    //$tokenname = $argv[$i+1];
    $tokenvalue = $argv[$i+2];
    if (!in_array($domain, $zones)) {
      $found = false;
      // The domain name is not in the zone list : find zone and extract subdomain
      $sd = explode('.', $domain);
      for ($j = 0; $j < count($sd)-1; $j++) {
        $subdomain = implode('.', array_slice($sd, 0, $j));
        $domain = implode('.', array_slice($sd, $j));
        if (in_array($domain, $zones)) {
          $found = true;
          break;
        }
      }
      if (!$found) {
        echo "INVALID DOMAIN {$argv[$i]} (not found in DNS zone)\n";
        exit(1);
      }
    }
    if (!isset($domains[$domain])) $domains[$domain] = array();
    $domains[$domain][$tokenvalue] = $subdomain;
  }
} else {
  //echo "UNSUPPORTED HOOK ".$argv[1]."\n";
  exit;
}

if ($argv[1] == 'deploy_challenge') {
  foreach ($domains as $domain => $values) {
    foreach ($values as $value => $subdomain) {
      echo "ADD ".($subdomain == '' ? '' : $subdomain.'.')."$domain TXT $value in zone $domain\n";
      $ovh->post('/domain/zone/'.$domain.'/record', array(
        'fieldType' => 'TXT',
        'subDomain' => '_acme-challenge'.($subdomain == '' ? '' : '.'.$subdomain),
        'target' => $value,
        'ttl' => 0
      ));
    }
    echo "REFRESH $domain\n";
    $ovh->post('/domain/zone/'.$domain.'/refresh', null);
  }
  echo "Waiting ".$waitdelay." seconds…\n";
  sleep($waitdelay);
} else if ($argv[1] == 'clean_challenge') {
  foreach ($domains as $domain => $values) {
    $recordids = $ovh->get('/domain/zone/'.$domain.'/record?fieldType=TXT');
    foreach ($recordids as $recordid) {
      $record =  $ovh->get('/domain/zone/'.$domain.'/record/'.$recordid);
      $subdomain = $record->subDomain;
      $value = $record->target;
      if (substr($subdomain, 0, 15) == '_acme-challenge') {
        $ovh->delete('/domain/zone/'.$domain.'/record/'.$recordid);
        if (isset($values[$value])) {
          echo "DELETE $domain $value\n";
          unset($values[$value]);
        } else {
          echo "UNKNOWN CHALLENGE $value in DNS zone $domain, deleting it\n";
        }
      }
    }
    if (count($values) > 0) {
      echo "CHALLENGES NOT FOUND in DNS zone $domain: ".implode(' ', $values)."\n";
    }
    $ovh->post('/domain/zone/'.$domain.'/refresh', null);
  }
}

class OvhApi {

    var $AK;
    var $AS;
    var $CK;
    var $timeDrift = 0;
    function __construct($_root, $_ak, $_as, $_ck) {
        // INIT vars
        $this->AK = $_ak;
        $this->AS = $_as;
        $this->CK = $_ck;
        $this->ROOT = $_root;

        // Compute time drift
        $serverTimeRequest = file_get_contents($this->ROOT . '/auth/time');
        if($serverTimeRequest !== FALSE)
        {
            $this->timeDrift = time() - (int)$serverTimeRequest;
        }
    }
    function call($method, $url, $body = NULL)
    {

        $url = $this->ROOT . $url;
        if($body)
        {
            $body = json_encode($body);
        }
        else
        {
            $body = "";
        }

        // Compute signature
        $time = time() - $this->timeDrift;
        $toSign = $this->AS.'+'.$this->CK.'+'.$method.'+'.$url.'+'.$body.'+'.$time;
        $signature = '$1$' . sha1($toSign);

        // Call
        $curl = curl_init($url);
        curl_setopt($curl, CURLOPT_HEADER, 0);
        curl_setopt($curl, CURLOPT_RETURNTRANSFER, 1);
        curl_setopt($curl, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($curl, CURLOPT_HTTPHEADER, array(
            'Content-Type: application/json',
            'X-Ovh-Application:' . $this->AK,
            'X-Ovh-Consumer:' . $this->CK,
            'X-Ovh-Signature:' . $signature,
            'X-Ovh-Timestamp:' . $time,
        ));
        if($body)
        {
            curl_setopt($curl, CURLOPT_POSTFIELDS, $body);
        }
        $result = curl_exec($curl);
        if($result === FALSE)
        {
            throw new OvhApi_UnknownException(curl_error($curl), 0);
        }
        $errorcode = curl_getinfo($curl, CURLINFO_HTTP_CODE);
        if ($errorcode == 404) {
            throw new Exception($result);
        } else if ($errorcode == 409) {
            throw new Exception($result);
        } else if ($errorcode != 200 && $errorcode != 201) {
            throw new Exception($errorcode.': '.$result);
        }
        return json_decode($result);
    }
    function get($url)
    {
        return $this->call("GET", $url);
    }
    function put($url, $body)
    {
        return $this->call("PUT", $url, $body);
    }
    function post($url, $body)
    {
        return $this->call("POST", $url, $body);
    }
    function delete($url)
    {
        return $this->call("DELETE", $url);
    }
}
