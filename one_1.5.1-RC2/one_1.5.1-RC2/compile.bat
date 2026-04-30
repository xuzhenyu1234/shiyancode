@echo off
set CP=.;lib/ECLA.jar;lib/DTNConsoleConnection.jar

javac -cp %CP% core/*.java
javac -cp %CP% movement/*.java
javac -cp %CP% report/*.java
javac -cp %CP% routing/*.java
javac -cp %CP% routing/trust/*.java
javac -cp %CP% gui/*.java
javac -cp %CP% input/*.java
javac -cp %CP% applications/*.java
javac -cp %CP% interfaces/*.java
