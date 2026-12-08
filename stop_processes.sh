#!/bin/bash

lxc delete control --force
lxc delete business-data --force
lxc delete logevidence --force
lxc delete credential --force

screen -S credential_mitm -X quit
screen -S business-data_mitm -X quit
screen -S cont_mitm -X quit
screen -S credential_mitm -X quiz
